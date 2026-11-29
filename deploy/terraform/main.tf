resource "kubernetes_namespace" "aiwall" {
  metadata {
    name = var.namespace
  }
}

resource "kubernetes_config_map" "aiwall" {
  metadata {
    name      = "aiwall"
    namespace = kubernetes_namespace.aiwall.metadata[0].name
  }

  data = {
    "aiwall.yaml" = var.config_yaml
  }
}

resource "kubernetes_deployment" "aiwall" {
  metadata {
    name      = "aiwall"
    namespace = kubernetes_namespace.aiwall.metadata[0].name
  }

  spec {
    replicas = 1

    selector {
      match_labels = {
        app = "aiwall"
      }
    }

    template {
      metadata {
        labels = {
          app = "aiwall"
        }
      }

      spec {
        container {
          name  = "aiwall"
          image = var.image

          port {
            name           = "http"
            container_port = 8080
          }

          env {
            name  = "AIWALL_CONFIG"
            value = "/app/aiwall.yaml"
          }

          env {
            name  = "AIWALL_PORT"
            value = "8080"
          }

          readiness_probe {
            http_get {
              path = "/healthz"
              port = "http"
            }
          }

          volume_mount {
            name       = "config"
            mount_path = "/app/aiwall.yaml"
            sub_path   = "aiwall.yaml"
          }

          volume_mount {
            name       = "data"
            mount_path = "/app/data"
          }
        }

        volume {
          name = "config"
          config_map {
            name = kubernetes_config_map.aiwall.metadata[0].name
          }
        }

        volume {
          name = "data"
          empty_dir {}
        }
      }
    }
  }
}

resource "kubernetes_service" "aiwall" {
  metadata {
    name      = "aiwall"
    namespace = kubernetes_namespace.aiwall.metadata[0].name
  }

  spec {
    selector = {
      app = "aiwall"
    }

    port {
      name        = "http"
      port        = 8080
      target_port = "http"
    }
  }
}
