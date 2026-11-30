# Configuración corregida. Solo laboratorio: se analiza con Checkov, nunca se aplica (terraform apply).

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

variable "admin_cidr" {
  description = "Red de administración (VPN) autorizada para SSH"
  type        = string
  default     = "10.20.0.0/24"
}

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "notes_backup" {
  description             = "Cifrado de los respaldos de notas"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  # Política explícita: solo la cuenta propietaria administra y usa la llave
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AdministracionPorLaCuenta"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_s3_bucket" "notes_backup" {
  # checkov:skip=CKV_AWS_144:Laboratorio de una sola región; la replicación entre regiones no se justifica sin datos reales
  # checkov:skip=CKV_AWS_18:El registro de acceso necesita un segundo bucket de logs; queda como mejora pendiente
  # checkov:skip=CKV2_AWS_62:Ningún proceso consume notificaciones de este bucket
  bucket = "appsec-lab-notes-backup"
}

# CORREGIDO: el bucket nunca puede hacerse público
resource "aws_s3_bucket_public_access_block" "notes_backup" {
  bucket                  = aws_s3_bucket.notes_backup.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "notes_backup" {
  bucket = aws_s3_bucket.notes_backup.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "notes_backup" {
  bucket = aws_s3_bucket.notes_backup.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.notes_backup.arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "notes_backup" {
  bucket = aws_s3_bucket.notes_backup.id

  rule {
    id     = "limpiar-versiones-antiguas"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 90
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# CORREGIDO: SSH solo desde la red de administración
resource "aws_security_group" "api" {
  # checkov:skip=CKV2_AWS_5:El laboratorio no declara la instancia; el grupo se adjuntaría a la que aloje la API
  name        = "appsec-lab-api"
  description = "Acceso a la API de notas"

  ingress {
    description = "SSH desde la red de administración"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
}
