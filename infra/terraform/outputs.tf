output "vpc_id" {
  description = "Identifiant du VPC cloisonné."
  value       = aws_vpc.main.id
}

output "private_app_subnet_ids" {
  description = "Sous-réseaux privés destinés au conteneur API durci."
  value       = aws_subnet.private_app[*].id
}

output "isolated_db_subnet_ids" {
  description = "Sous-réseaux isolés dédiés à RDS PostgreSQL (sans IP publique)."
  value       = aws_subnet.isolated_db[*].id
}

output "rds_endpoint" {
  description = "Endpoint privé PostgreSQL 16 (accessible uniquement depuis le SG applicatif)."
  value       = aws_db_instance.postgres.endpoint
}

output "kms_key_arn" {
  description = "ARN de la clé KMS utilisée pour le chiffrement des logs VPC et de RDS."
  value       = aws_kms_key.security.arn
}
