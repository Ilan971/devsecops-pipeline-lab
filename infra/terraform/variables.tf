variable "project_name" {
  description = "Nom du projet utilisé pour le préfixage et le tagging des ressources."
  type        = string
  default     = "devsecops-pipeline-lab"
}

variable "environment" {
  description = "Environnement cible (dev, staging, prod)."
  type        = string
  default     = "prod"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment doit être dev, staging ou prod."
  }
}

variable "aws_region" {
  description = "Région AWS souveraine européenne (eu-west-3 Paris par défaut)."
  type        = string
  default     = "eu-west-3"
}

variable "vpc_cidr" {
  description = "Plage CIDR du VPC cloisonné."
  type        = string
  default     = "10.20.0.0/16"
}

variable "availability_zones" {
  description = "Zones de disponibilité pour la haute disponibilité Multi-AZ."
  type        = list(string)
  default     = ["eu-west-3a", "eu-west-3b"]
}

variable "db_instance_class" {
  description = "Classe d'instance RDS PostgreSQL."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_name" {
  description = "Nom de la base de données PostgreSQL."
  type        = string
  default     = "incidents"
}

variable "db_username" {
  description = "Utilisateur maître RDS (mot de passe géré automatiquement par AWS Secrets Manager)."
  type        = string
  default     = "app_admin"
}
