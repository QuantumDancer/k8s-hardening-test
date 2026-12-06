# The shared-services account's repo-chosen AWS profile. The owner defines it in the local AWS
# config (docs/account-bootstrap.md); the account ID and SSO details never appear in the repo.
locals {
  profile = "k8sht-shared-services"
}
