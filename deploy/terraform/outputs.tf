output "namespace" {
  value = kubernetes_namespace.aiwall.metadata[0].name
}

output "service" {
  value = kubernetes_service.aiwall.metadata[0].name
}
