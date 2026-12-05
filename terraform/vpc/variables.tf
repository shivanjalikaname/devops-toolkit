variable "name" {
  description = "Name prefix for every resource, e.g. prod-eu-west-1."
  type        = string

  validation {
    condition     = can(regex("^[a-zA-Z0-9][a-zA-Z0-9-]{0,40}$", var.name))
    error_message = "name must be 1-41 chars of letters, digits and hyphens."
  }
}

variable "cidr_block" {
  description = "IPv4 CIDR for the VPC. /16 to /24; leave room for peering with other VPCs."
  type        = string
  default     = "10.0.0.0/16"

  validation {
    condition     = can(cidrhost(var.cidr_block, 0)) && tonumber(split("/", var.cidr_block)[1]) >= 16 && tonumber(split("/", var.cidr_block)[1]) <= 24
    error_message = "cidr_block must be a valid IPv4 CIDR between /16 and /24."
  }
}

variable "azs" {
  description = "Availability zones to use. Empty picks the first az_count zones that are available in the region."
  type        = list(string)
  default     = []
}

variable "az_count" {
  description = "Number of AZs when azs is empty."
  type        = number
  default     = 3

  validation {
    condition     = var.az_count >= 1 && var.az_count <= 6
    error_message = "az_count must be between 1 and 6."
  }
}

variable "subnet_newbits" {
  description = <<-EOT
    Bits added to the VPC prefix for each subnet when subnets are derived
    automatically. 4 on a /16 gives /20 subnets (4091 usable IPs each).
    Public subnets take netnums 0..n-1, private subnets 8..8+n-1, so the
    layout stays stable if you add AZs later.
  EOT
  type        = number
  default     = 4

  validation {
    condition     = var.subnet_newbits >= 4 && var.subnet_newbits <= 8
    error_message = "subnet_newbits must be between 4 and 8 (at least 16 subnet slots)."
  }
}

variable "public_subnet_cidrs" {
  description = "Explicit public subnet CIDRs, one per AZ in order. Overrides automatic derivation."
  type        = list(string)
  default     = []
}

variable "private_subnet_cidrs" {
  description = "Explicit private subnet CIDRs, one per AZ in order. Overrides automatic derivation."
  type        = list(string)
  default     = []
}

variable "nat_gateway_mode" {
  description = <<-EOT
    none   - private subnets have no internet egress (use VPC endpoints)
    single - one NAT gateway in the first AZ; cheap, but egress dies with that AZ
    per_az - one NAT gateway per AZ; the production default
  EOT
  type        = string
  default     = "per_az"

  validation {
    condition     = contains(["none", "single", "per_az"], var.nat_gateway_mode)
    error_message = "nat_gateway_mode must be one of: none, single, per_az."
  }
}

variable "map_public_ip_on_launch" {
  description = "Auto-assign public IPs in public subnets. Off by default; load balancers do not need it."
  type        = bool
  default     = false
}

variable "enable_s3_endpoint" {
  description = "Create a free S3 gateway endpoint on all route tables, keeping S3 traffic off the NAT bill."
  type        = bool
  default     = true
}

variable "enable_dynamodb_endpoint" {
  description = "Create a free DynamoDB gateway endpoint on all route tables."
  type        = bool
  default     = false
}

variable "flow_logs_retention_days" {
  description = "Send VPC flow logs to CloudWatch Logs with this retention. 0 disables flow logs."
  type        = number
  default     = 30

  validation {
    condition = var.flow_logs_retention_days == 0 || contains(
      [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653],
      var.flow_logs_retention_days
    )
    error_message = "flow_logs_retention_days must be 0 or a retention value CloudWatch Logs accepts (1, 3, 5, 7, 14, 30, 60, 90, ...)."
  }
}

variable "flow_logs_traffic_type" {
  description = "ACCEPT, REJECT or ALL. REJECT is the cheap option when you only need security forensics."
  type        = string
  default     = "ALL"

  validation {
    condition     = contains(["ACCEPT", "REJECT", "ALL"], var.flow_logs_traffic_type)
    error_message = "flow_logs_traffic_type must be ACCEPT, REJECT or ALL."
  }
}

variable "public_subnet_tags" {
  description = "Extra tags for public subnets, e.g. { \"kubernetes.io/role/elb\" = \"1\" }."
  type        = map(string)
  default     = {}
}

variable "private_subnet_tags" {
  description = "Extra tags for private subnets, e.g. { \"kubernetes.io/role/internal-elb\" = \"1\" }."
  type        = map(string)
  default     = {}
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default     = {}
}
