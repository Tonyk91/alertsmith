# Alertsmith on Cloud Run.
#
# The interesting part of this file is not that it deploys a container. It is
# that the service account attached to the revision has no permission to change
# anything — no compute.instances.stop, no IAM write, nothing that could carry out
# a containment action. The approval gate in the application is the first control;
# this is the second, and it holds even if the first is bypassed by a bug.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

variable "project_id" {
  type        = string
  description = "GCP project hosting the service."
}

variable "region" {
  type    = string
  default = "europe-north1" # Finland; closest region to Stockholm.
}

variable "image" {
  type        = string
  description = "Fully qualified container image, e.g. europe-north1-docker.pkg.dev/PROJECT/alertsmith/alertsmith:SHA"
}

variable "invoker_group" {
  type        = string
  description = "Google group allowed to reach the service, e.g. group:soc@example.com"
}

# --- identity ---------------------------------------------------------------

resource "google_service_account" "alertsmith" {
  account_id   = "alertsmith-run"
  display_name = "Alertsmith MCP server"
  description  = "Read-only SOC triage surface. Deliberately holds no mutating permissions."
}

# Read alerts and write its own audit stream. Nothing else.
resource "google_project_iam_member" "log_reader" {
  project = var.project_id
  role    = "roles/logging.viewer"
  member  = "serviceAccount:${google_service_account.alertsmith.email}"
}

resource "google_project_iam_member" "scc_findings_reader" {
  project = var.project_id
  role    = "roles/securitycenter.findingsViewer"
  member  = "serviceAccount:${google_service_account.alertsmith.email}"
}

# --- audit storage ----------------------------------------------------------

# Retention is enforced by the bucket, not by the application, so a compromised
# application cannot shorten it.
resource "google_storage_bucket" "audit" {
  name                        = "${var.project_id}-alertsmith-audit"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  retention_policy {
    retention_period = 31536000 # 365 days
  }
}

resource "google_storage_bucket_iam_member" "audit_writer" {
  bucket = google_storage_bucket.audit.name
  role   = "roles/storage.objectCreator" # create, never overwrite or delete
  member = "serviceAccount:${google_service_account.alertsmith.email}"
}

# --- service ----------------------------------------------------------------

resource "google_cloud_run_v2_service" "alertsmith" {
  name     = "alertsmith"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {
    service_account = google_service_account.alertsmith.email

    scaling {
      min_instance_count = 0
      max_instance_count = 3
    }

    containers {
      image = var.image

      env {
        name  = "ALERTSMITH_AUDIT_BUCKET"
        value = google_storage_bucket.audit.name
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
      }

      startup_probe {
        tcp_socket { port = 8080 }
        initial_delay_seconds = 3
        failure_threshold     = 6
      }
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "invoker" {
  name     = google_cloud_run_v2_service.alertsmith.name
  location = google_cloud_run_v2_service.alertsmith.location
  role     = "roles/run.invoker"
  member   = var.invoker_group
}

output "service_url" {
  value = google_cloud_run_v2_service.alertsmith.uri
}

output "service_account" {
  value       = google_service_account.alertsmith.email
  description = "Verify with: gcloud projects get-iam-policy PROJECT --flatten=bindings --filter=alertsmith-run"
}
