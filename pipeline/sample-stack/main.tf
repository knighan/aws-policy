terraform {
  required_version = "= 1.9.8"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.80.0"
    }
  }
}

# Stubbed for credential-less planning (CI and local).
# VIOLATION 1 (region_clearlist): ap-southeast-1 is not in policy/data/allowed_regions.json
provider "aws" {
  region                      = "ap-southeast-1"
  access_key                  = "mock_access_key"
  secret_key                  = "mock_secret_key"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

# VIOLATION 2 (mandatory_tags): no Environment/Owner/DataClassification/CostCenter tags
# VIOLATION 3 (rds_encryption): storage_encrypted = false
resource "aws_db_instance" "demo" {
  identifier          = "demo-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "demo"
  password            = "not-a-real-password-1234"
  storage_encrypted   = false
  publicly_accessible = false
  skip_final_snapshot = true
  tags                = { Name = "demo-db" } # none of the 4 mandatory tags
}
