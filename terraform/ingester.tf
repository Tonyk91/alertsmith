# The Go ingest service.
#
# Split from the MCP service on purpose. They have different exposure and
# different blast radius: the ingester takes input from log producers and needs
# no read access to anything, while the MCP service is reachable by an agent and
# reads findings. Two service accounts means a compromise of the input path does
# not inherit the read path's permissions.

resource "google_artifact_registry_repository" "alertsmith" {
  location      = var.region
  repository_id = "alertsmith"
  format        = "DOCKER"
  description   = "Alertsmith service images"
}

resource "google_service_account" "ingester" {
  account_id   = "alertsmith-ingester"
  display_name = "Alertsmith log ingester"
  description  = "Normalises inbound log batches. Holds no read access to findings."
}

resource "google_cloud_run_v2_service" "ingester" {
  name     = "alertsmith-ingester"
  location = var.region

  # Producers reach this through the load balancer, never from the open internet.
  ingress = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"

  template {
    service_account = google_service_account.ingester.email

    scaling {
      min_instance_count = 0
      max_instance_count = 10
    }

    containers {
      image = var.ingester_image

      env {
        name  = "ALERTSMITH_ENDPOINT"
        value = "${google_cloud_run_v2_service.alertsmith.uri}/events"
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
      }

      startup_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        initial_delay_seconds = 2
        failure_threshold     = 6
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        period_seconds = 30
      }
    }
  }
}

# The ingester is the only principal allowed to call the detection service.
resource "google_cloud_run_v2_service_iam_member" "ingester_calls_alertsmith" {
  name     = google_cloud_run_v2_service.alertsmith.name
  location = google_cloud_run_v2_service.alertsmith.location
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.ingester.email}"
}

resource "google_cloud_run_v2_service_iam_member" "producers_call_ingester" {
  name     = google_cloud_run_v2_service.ingester.name
  location = google_cloud_run_v2_service.ingester.location
  role     = "roles/run.invoker"
  member   = var.log_producer_principal
}

# --- secrets ----------------------------------------------------------------
#
# Values are never in Terraform. These resources create the containers and grant
# access; the versions are added out of band with `gcloud secrets versions add`,
# so a secret cannot end up in state or in a plan output.

resource "google_secret_manager_secret" "slack_signing" {
  secret_id = "alertsmith-slack-signing-secret"
  replication {
    user_managed {
      replicas { location = var.region }
    }
  }
}

resource "google_secret_manager_secret" "jira_token" {
  secret_id = "alertsmith-jira-token"
  replication {
    user_managed {
      replicas { location = var.region }
    }
  }
}

resource "google_secret_manager_secret_iam_member" "alertsmith_reads_slack" {
  secret_id = google_secret_manager_secret.slack_signing.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.alertsmith.email}"
}

resource "google_secret_manager_secret_iam_member" "alertsmith_reads_jira" {
  secret_id = google_secret_manager_secret.jira_token.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.alertsmith.email}"
}

variable "ingester_image" {
  type        = string
  description = "Container image for the Go ingester."
}

variable "log_producer_principal" {
  type        = string
  description = "Principal allowed to post log batches, e.g. serviceAccount:fluentbit@..."
}

output "ingester_url" {
  value = google_cloud_run_v2_service.ingester.uri
}

output "ingester_service_account" {
  value       = google_service_account.ingester.email
  description = "Holds no findings access; verify before granting anything to it."
}
