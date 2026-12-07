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

# 1. Public S3 bucket without encryption, versioning, or Public Access Block
resource "aws_s3_bucket" "student_uploads" {
  bucket = "student-capstone-api-uploads"
  acl    = "public-read"
}

# 2. Overly permissive Security Group opening SSH (22), PostgreSQL (5432), and HTTP (80) to 0.0.0.0/0
resource "aws_security_group" "api_sg" {
  name        = "student-api-sg"
  description = "Insecure open security group for student API"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# 3. EC2 instance with public IP, unencrypted EBS root volume, and IMDSv1 allowed
resource "aws_instance" "api_server" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.api_sg.id]

  root_block_device {
    volume_size = 20
    encrypted   = false
  }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  tags = {
    Name = "student-api-server"
  }
}
