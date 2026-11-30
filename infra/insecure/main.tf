# ⚠️ CONFIGURACIÓN DELIBERADAMENTE INSEGURA — solo laboratorio, nunca se aplica (terraform apply).
# Respaldo de las notas de la API y la regla de red de la instancia que la aloja.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket" "notes_backup" {
  bucket = "appsec-lab-notes-backup"
}

# DEFECTO: el bucket de respaldos puede hacerse público
resource "aws_s3_bucket_public_access_block" "notes_backup" {
  bucket                  = aws_s3_bucket.notes_backup.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# DEFECTO: SSH abierto a todo Internet
resource "aws_security_group" "api" {
  name        = "appsec-lab-api"
  description = "Acceso a la API de notas"

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
