output "vpc_id" {
  description = "ID of the VPC."
  value       = aws_vpc.this.id
}

output "vpc_cidr_block" {
  description = "IPv4 CIDR of the VPC."
  value       = aws_vpc.this.cidr_block
}

output "azs" {
  description = "AZs the subnets were placed in, in order."
  value       = local.azs
}

output "public_subnet_ids" {
  description = "Public subnet IDs, in AZ order."
  value       = [for az in local.azs : aws_subnet.public[az].id]
}

output "private_subnet_ids" {
  description = "Private subnet IDs, in AZ order."
  value       = [for az in local.azs : aws_subnet.private[az].id]
}

output "public_subnets_by_az" {
  description = "Map of AZ => { id, cidr } for public subnets."
  value       = { for az, s in aws_subnet.public : az => { id = s.id, cidr = s.cidr_block } }
}

output "private_subnets_by_az" {
  description = "Map of AZ => { id, cidr } for private subnets."
  value       = { for az, s in aws_subnet.private : az => { id = s.id, cidr = s.cidr_block } }
}

output "public_route_table_id" {
  description = "Route table shared by all public subnets."
  value       = aws_route_table.public.id
}

output "private_route_table_ids" {
  description = "Private route table IDs, in AZ order. Add TGW or peering routes here."
  value       = [for az in local.azs : aws_route_table.private[az].id]
}

output "nat_public_ips" {
  description = "Elastic IPs of the NAT gateways, for allowlisting on third-party firewalls."
  value       = [for az in local.nat_azs : aws_eip.nat[az].public_ip]
}

output "flow_log_group_name" {
  description = "CloudWatch log group receiving flow logs, or null when disabled."
  value       = one(aws_cloudwatch_log_group.flow_logs[*].name)
}
