variable "namespace" {
  type    = string
  default = "aiwall"
}

variable "image" {
  type    = string
  default = "aiwall:0.2.1"
}

variable "config_yaml" {
  type = string
  default = <<-EOT
    server:
      host: 0.0.0.0
      port: 8080
    providers: []
    policies: []
    logging:
      store: sqlite:///data/aiwall.db
  EOT
}
