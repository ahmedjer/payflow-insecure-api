# PayFlow - Hardened GCP infrastructure

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "7.35.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# Dedicated private network

resource "google_compute_network" "payflow_vpc" {
  name                    = "payflow-private-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "payflow_subnet" {
  name                     = "payflow-private-subnet"
  ip_cidr_range            = "10.10.0.0/24"
  region                   = "europe-west1"
  network                  = google_compute_network.payflow_vpc.id
  private_ip_google_access = true

  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 1.0
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

# Dedicated service account: no user-managed keys

resource "google_service_account" "payflow_app" {
  account_id   = "payflow-app"
  display_name = "PayFlow application identity"
}

# Private bucket for access logs

resource "google_storage_bucket" "payflow_logs" {
  #checkov:skip=CKV_GCP_62:Dedicated access-log destination. Storage Data Access audit logs configured at project level; validate before production. Review 2027-01-15.

  name                        = "payflow-fintech-audit-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      age = 365
    }

    action {
      type = "Delete"
    }
  }
}

# Authorize Google Cloud Storage to deliver access logs

resource "google_storage_bucket_iam_member" "log_writer" {
  bucket = google_storage_bucket.payflow_logs.name
  role   = "roles/storage.objectCreator"
  member = "group:cloud-storage-analytics@google.com"
}

# Private merchant invoices and exports

resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket        = google_storage_bucket.payflow_logs.name
    log_object_prefix = "invoice-access"
  }
}

resource "google_storage_bucket_iam_member" "app_invoices" {
  bucket = google_storage_bucket.payflow_invoices.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.payflow_app.email}"
}

# Restrict PostgreSQL traffic to application subnet

resource "google_compute_firewall" "allow_private_postgres" {
  name          = "payflow-allow-private-postgres"
  network       = google_compute_network.payflow_vpc.name
  direction     = "INGRESS"
  source_ranges = ["10.10.0.0/24"]
  target_tags   = ["payflow-db"]

  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# Private Service Access for Cloud SQL

resource "google_compute_global_address" "private_sql_range" {
  name          = "payflow-private-sql-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 24
  network       = google_compute_network.payflow_vpc.id
}

resource "google_service_networking_connection" "private_sql" {
  network                 = google_compute_network.payflow_vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [
    google_compute_global_address.private_sql_range.name
  ]
}

# Hardened PostgreSQL instance

resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  depends_on = [
    google_service_networking_connection.private_sql
  ]

  settings {
    tier              = "db-f1-micro"
    disk_autoresize   = true
    availability_type = "ZONAL"

    ip_configuration {
      ipv4_enabled    = false
      private_network = google_compute_network.payflow_vpc.id
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled                        = true
      start_time                     = "03:00"
      point_in_time_recovery_enabled = true
      transaction_log_retention_days = 7

      backup_retention_settings {
        retained_backups = 7
        retention_unit   = "COUNT"
      }
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }

    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }

    database_flags {
      name  = "log_hostname"
      value = "on"
    }

    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }

    database_flags {
      name  = "pgaudit.log"
      value = "ddl,role,write"
    }

    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    database_flags {
      name  = "log_min_messages"
      value = "error"
    }

    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }

    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }

    database_flags {
      name  = "log_duration"
      value = "on"
    }
  }
}

# Audit Cloud Storage access independently of bucket access logs

resource "google_project_iam_audit_config" "storage_audit" {
  project = "payflow-fintech-prod"
  service = "storage.googleapis.com"

  audit_log_config {
    log_type = "ADMIN_READ"
  }

  audit_log_config {
    log_type = "DATA_READ"
  }

  audit_log_config {
    log_type = "DATA_WRITE"
  }
}
