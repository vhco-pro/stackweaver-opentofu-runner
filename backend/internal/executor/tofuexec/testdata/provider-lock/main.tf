terraform {
  required_providers {
    test = {
      source  = "registry.opentofu.org/example/test"
      version = "~> 1.0"
    }
  }
}

resource "terraform_data" "example" {
  input = "example"
}
