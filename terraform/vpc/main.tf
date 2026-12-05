# vpc - Two-tier AWS VPC: public and private subnets across AZs, NAT egress, flow logs.
#
# Deliberately small. It covers the layout most workloads need and leaves
# everything else (TGW attachments, interface endpoints, IPv6) to the caller,
# who can hang them off the IDs in outputs.tf.
#
# Defaults lean safe: the default security group is stripped of all rules, public
# subnets do not hand out public IPs, flow logs are on, and an S3 gateway endpoint
# keeps bucket traffic off the NAT gateways (where it is billed per GB).
#
# Usage:
#   module "vpc" {
#     source     = "github.com/shivanjalikaname/devops-toolkit//terraform/vpc"
#     name       = "prod-eu-west-1"
#     cidr_block = "10.20.0.0/16"
#     tags       = { owner = "platform", env = "prod" }
#   }
#
# Examples:
#   # Dev account: one NAT gateway instead of three (~2/3 of the NAT bill saved)
#   nat_gateway_mode = "single"
#
#   # EKS: tag subnets for the AWS Load Balancer Controller
#   public_subnet_tags  = { "kubernetes.io/role/elb" = "1" }
#   private_subnet_tags = { "kubernetes.io/role/internal-elb" = "1" }
#
#   # Fixed layout agreed with the network team
#   azs                  = ["eu-west-1a", "eu-west-1b"]
#   public_subnet_cidrs  = ["10.20.0.0/22", "10.20.4.0/22"]
#   private_subnet_cidrs = ["10.20.64.0/18", "10.20.128.0/18"]

data "aws_availability_zones" "available" {
  state = "available"

  # Local Zones and Wavelength zones have a different feature set; skip them.
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_region" "current" {}

locals {
  azs = length(var.azs) > 0 ? var.azs : slice(data.aws_availability_zones.available.names, 0, var.az_count)

  public_cidrs = length(var.public_subnet_cidrs) > 0 ? var.public_subnet_cidrs : [
    for i in range(length(local.azs)) : cidrsubnet(var.cidr_block, var.subnet_newbits, i)
  ]
  private_cidrs = length(var.private_subnet_cidrs) > 0 ? var.private_subnet_cidrs : [
    for i in range(length(local.azs)) : cidrsubnet(var.cidr_block, var.subnet_newbits, 8 + i)
  ]

  # try() so a short explicit list reaches the precondition on aws_vpc with a
  # readable message instead of failing here with an index error.
  public  = { for i, az in local.azs : az => try(local.public_cidrs[i], null) }
  private = { for i, az in local.azs : az => try(local.private_cidrs[i], null) }

  # AZs that get their own NAT gateway, and which NAT each private route table uses.
  nat_azs = (
    var.nat_gateway_mode == "per_az" ? local.azs :
    var.nat_gateway_mode == "single" ? [local.azs[0]] : []
  )
  nat_for_az = {
    for az in local.azs : az => (var.nat_gateway_mode == "per_az" ? az : local.azs[0])
  }

  flow_logs = var.flow_logs_retention_days > 0
}

resource "aws_vpc" "this" {
  cidr_block           = var.cidr_block
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(var.tags, { Name = var.name })

  lifecycle {
    precondition {
      condition     = length(local.azs) >= 1 && length(local.azs) <= 6
      error_message = "Need between 1 and 6 AZs (got ${length(local.azs)})."
    }
    precondition {
      condition = (
        (length(var.public_subnet_cidrs) == 0 || length(var.public_subnet_cidrs) == length(local.azs)) &&
        (length(var.private_subnet_cidrs) == 0 || length(var.private_subnet_cidrs) == length(local.azs))
      )
      error_message = "public_subnet_cidrs and private_subnet_cidrs must each be empty or have one entry per AZ."
    }
  }
}

# Taking over the default SG with no rules means anything launched without an
# explicit security group gets no traffic, instead of all traffic from its peers.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name}-default-do-not-use" })
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = var.name })
}

resource "aws_subnet" "public" {
  for_each = local.public

  vpc_id                  = aws_vpc.this.id
  availability_zone       = each.key
  cidr_block              = each.value
  map_public_ip_on_launch = var.map_public_ip_on_launch

  tags = merge(var.tags, var.public_subnet_tags, {
    Name = "${var.name}-public-${each.key}"
    tier = "public"
  })
}

resource "aws_subnet" "private" {
  for_each = local.private

  vpc_id            = aws_vpc.this.id
  availability_zone = each.key
  cidr_block        = each.value

  tags = merge(var.tags, var.private_subnet_tags, {
    Name = "${var.name}-private-${each.key}"
    tier = "private"
  })
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name}-public" })
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "public" {
  for_each = aws_subnet.public

  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

resource "aws_eip" "nat" {
  for_each = toset(local.nat_azs)

  domain = "vpc"
  tags   = merge(var.tags, { Name = "${var.name}-nat-${each.key}" })

  depends_on = [aws_internet_gateway.this]
}

resource "aws_nat_gateway" "this" {
  for_each = toset(local.nat_azs)

  allocation_id = aws_eip.nat[each.key].id
  subnet_id     = aws_subnet.public[each.key].id
  tags          = merge(var.tags, { Name = "${var.name}-${each.key}" })

  depends_on = [aws_internet_gateway.this]
}

# One private route table per AZ even with a single NAT, so moving from
# "single" to "per_az" later only swaps routes instead of re-associating subnets.
resource "aws_route_table" "private" {
  for_each = local.private

  vpc_id = aws_vpc.this.id
  tags   = merge(var.tags, { Name = "${var.name}-private-${each.key}" })
}

resource "aws_route" "private_nat" {
  for_each = var.nat_gateway_mode == "none" ? {} : local.nat_for_az

  route_table_id         = aws_route_table.private[each.key].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[each.value].id
}

resource "aws_route_table_association" "private" {
  for_each = aws_subnet.private

  subnet_id      = each.value.id
  route_table_id = aws_route_table.private[each.key].id
}

locals {
  all_route_table_ids = concat([aws_route_table.public.id], [for rt in aws_route_table.private : rt.id])
  gateway_endpoints = merge(
    var.enable_s3_endpoint ? { s3 = "s3" } : {},
    var.enable_dynamodb_endpoint ? { dynamodb = "dynamodb" } : {},
  )
}

resource "aws_vpc_endpoint" "gateway" {
  for_each = local.gateway_endpoints

  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.${each.value}"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = local.all_route_table_ids

  tags = merge(var.tags, { Name = "${var.name}-${each.key}" })
}

# --- Flow logs -------------------------------------------------------------

resource "aws_cloudwatch_log_group" "flow_logs" {
  count = local.flow_logs ? 1 : 0

  name              = "/vpc/${var.name}/flow-logs"
  retention_in_days = var.flow_logs_retention_days
  tags              = var.tags
}

data "aws_iam_policy_document" "flow_logs_assume" {
  count = local.flow_logs ? 1 : 0

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "flow_logs_write" {
  count = local.flow_logs ? 1 : 0

  statement {
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    resources = ["${aws_cloudwatch_log_group.flow_logs[0].arn}:*"]
  }
}

resource "aws_iam_role" "flow_logs" {
  count = local.flow_logs ? 1 : 0

  name_prefix        = "${substr(var.name, 0, 24)}-flowlogs-"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_assume[0].json
  tags               = var.tags
}

resource "aws_iam_role_policy" "flow_logs" {
  count = local.flow_logs ? 1 : 0

  name   = "write-flow-logs"
  role   = aws_iam_role.flow_logs[0].id
  policy = data.aws_iam_policy_document.flow_logs_write[0].json
}

resource "aws_flow_log" "this" {
  count = local.flow_logs ? 1 : 0

  vpc_id                   = aws_vpc.this.id
  traffic_type             = var.flow_logs_traffic_type
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow_logs[0].arn
  iam_role_arn             = aws_iam_role.flow_logs[0].arn
  max_aggregation_interval = 60

  tags = merge(var.tags, { Name = var.name })
}
