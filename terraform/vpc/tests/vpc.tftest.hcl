mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["eu-west-1a", "eu-west-1b", "eu-west-1c"] }
  }
  mock_data "aws_region" {
    defaults = { region = "eu-west-1" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:eu-west-1:123456789012:log-group:x" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/x" }
  }
}

variables { name = "test" }

run "per_az_default" {
  command = apply
  assert {
    condition     = jsonencode(local.public_cidrs) == jsonencode(["10.0.0.0/20", "10.0.16.0/20", "10.0.32.0/20"])
    error_message = "public cidrs ${jsonencode(local.public_cidrs)}"
  }
  assert {
    condition     = local.private_cidrs[0] == "10.0.128.0/20"
    error_message = "private cidr ${local.private_cidrs[0]}"
  }
  assert {
    condition     = length(aws_nat_gateway.this) == 3 && length(aws_route.private_nat) == 3
    error_message = "expected 3 NAT"
  }
  assert {
    condition     = aws_vpc_endpoint.gateway["s3"].service_name == "com.amazonaws.eu-west-1.s3"
    error_message = "s3 endpoint"
  }
  assert {
    condition     = length(aws_flow_log.this) == 1
    error_message = "flow log"
  }
}

run "single_nat_two_azs" {
  command = apply
  variables {
    az_count                 = 2
    nat_gateway_mode         = "single"
    flow_logs_retention_days = 0
  }
  assert {
    condition     = length(aws_nat_gateway.this) == 1 && length(aws_route.private_nat) == 2
    error_message = "single NAT"
  }
  assert {
    condition     = aws_route.private_nat["eu-west-1b"].nat_gateway_id == aws_nat_gateway.this["eu-west-1a"].id
    error_message = "b should route via a"
  }
  assert {
    condition     = length(aws_flow_log.this) == 0
    error_message = "flow logs should be off"
  }
}

run "no_nat" {
  command = plan
  variables { nat_gateway_mode = "none" }
  assert {
    condition     = length(aws_nat_gateway.this) == 0 && length(aws_route.private_nat) == 0 && length(aws_eip.nat) == 0
    error_message = "no NAT"
  }
}

run "bad_explicit_cidrs" {
  command = plan
  variables { public_subnet_cidrs = ["10.0.0.0/24"] }
  expect_failures = [aws_vpc.this]
}

run "bad_retention" {
  command = plan
  variables { flow_logs_retention_days = 10 }
  expect_failures = [var.flow_logs_retention_days]
}
