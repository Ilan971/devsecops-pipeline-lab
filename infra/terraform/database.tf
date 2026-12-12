# ------------------------------------------------------------------------------
# Base de données PostgreSQL 16 isolée, chiffrée KMS, Multi-AZ, sans IP publique
# ------------------------------------------------------------------------------
resource "aws_db_subnet_group" "isolated" {
  name        = "${var.project_name}-${var.environment}-db-subnets"
  description = "Sous-reseaux isoles dedies a RDS PostgreSQL (aucune IP publique)"
  subnet_ids  = aws_subnet.isolated_db[*].id
}

resource "aws_db_parameter_group" "postgres16_hardened" {
  name        = "${var.project_name}-${var.environment}-pg16-hardened"
  family      = "postgres16"
  description = "Parametres PostgreSQL 16 durcis (TLS force, journalisation connexions/deconnexions)"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }
}

resource "aws_db_instance" "postgres" {
  identifier     = "${var.project_name}-${var.environment}-pg"
  engine         = "postgres"
  engine_version = "16.4"
  instance_class = var.db_instance_class

  db_name                     = var.db_name
  username                    = var.db_username
  manage_master_user_password = true # Mot de passe généré et roté par AWS Secrets Manager

  allocated_storage     = 20
  max_allocated_storage = 50
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.security.arn

  db_subnet_group_name   = aws_db_subnet_group.isolated.name
  vpc_security_group_ids = [aws_security_group.db.id]
  parameter_group_name   = aws_db_parameter_group.postgres16_hardened.name

  publicly_accessible                 = false
  multi_az                            = true
  deletion_protection                 = true
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "${var.project_name}-${var.environment}-final-snapshot"
  backup_retention_period             = 7
  auto_minor_version_upgrade          = true
  iam_database_authentication_enabled = true
  ca_cert_identifier                  = "rds-ca-rsa2048-g1"

  performance_insights_enabled          = true
  performance_insights_kms_key_id       = aws_kms_key.security.arn
  performance_insights_retention_period = 7
  enabled_cloudwatch_logs_exports       = ["postgresql", "upgrade"]
}
