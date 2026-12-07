variable "aws_region" {
  description = "AWS region for hardened student API deployment"
  type        = string
  default     = "ap-southeast-1"
}

variable "aws_account_id" {
  description = "AWS account ID for KMS key policy"
  type        = string
  default     = "123456789012"
}

variable "vpc_id" {
  description = "Target private VPC ID"
  type        = string
  default     = "vpc-0123456789abcdef0"
}

variable "private_subnet_id" {
  description = "Private subnet ID for EC2 API server"
  type        = string
  default     = "subnet-0123456789abcdef0"
}

variable "internal_vpc_cidr" {
  description = "Internal VPC CIDR allowed to call the API"
  type        = string
  default     = "10.0.0.0/16"
}

variable "app_subnet_cidr" {
  description = "Application subnet CIDR allowed to reach PostgreSQL"
  type        = string
  default     = "10.0.2.0/24"
}
