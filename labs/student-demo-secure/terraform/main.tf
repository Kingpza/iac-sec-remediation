terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

resource "aws_kms_key" "api_secrets_kms" {
  description             = "KMS key for encrypting student API data, EBS volumes, and logs"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableIAMUserPermissions"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.aws_account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowCloudWatchLogs"
        Effect = "Allow"
        Principal = {
          Service = "logs.${var.aws_region}.amazonaws.com"
        }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*"
        ]
        Resource = "*"
      }
    ]
  })
}

# 1. Hardened S3 Bucket (preserves upload storage, blocks public access, enables KMS encryption & versioning)
resource "aws_s3_bucket" "student_uploads" {
  bucket = "student-capstone-api-uploads"
}

resource "aws_s3_bucket_public_access_block" "student_uploads_pab" {
  bucket                  = aws_s3_bucket.student_uploads.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "student_uploads_ownership" {
  bucket = aws_s3_bucket.student_uploads.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "student_uploads_versioning" {
  bucket = aws_s3_bucket.student_uploads.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "student_uploads_sse" {
  bucket = aws_s3_bucket.student_uploads.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.api_secrets_kms.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "student_uploads_lifecycle" {
  bucket = aws_s3_bucket.student_uploads.id
  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# 2. Hardened Security Group (closes 0.0.0.0/0, restricts CIDR to internal VPC & app subnet)
resource "aws_security_group" "api_sg" {
  name        = "student-api-sg"
  description = "Restricted security group for student API and internal services"
  vpc_id      = var.vpc_id

  ingress {
    description = "Allow HTTPS traffic from internal VPC load balancer"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.internal_vpc_cidr]
  }

  ingress {
    description = "Allow PostgreSQL access only from application subnet"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = [var.app_subnet_cidr]
  }

  egress {
    description = "Allow outbound HTTPS inside internal VPC endpoints"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.internal_vpc_cidr]
  }
}

# 3. Hardened EC2 Instance (private IP, KMS-encrypted EBS, IMDSv2 required, monitoring & EBS optimization)
resource "aws_instance" "api_server" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.micro"
  subnet_id                   = var.private_subnet_id
  associate_public_ip_address = false
  ebs_optimized               = true
  monitoring                  = true
  vpc_security_group_ids      = [aws_security_group.api_sg.id]

  root_block_device {
    volume_size = 20
    encrypted   = true
    kms_key_id  = aws_kms_key.api_secrets_kms.arn
  }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  tags = {
    Name = "student-api-server"
  }
}

resource "aws_cloudwatch_log_group" "api_logs" {
  name              = "/student-portal/api"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.api_secrets_kms.arn
}
