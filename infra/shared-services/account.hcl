# The owner defines the profile in the local AWS config (docs/account-bootstrap.md); the account ID
# and SSO details never appear in the repo.
locals {
  profile        = "k8sht-shared-services"
  account_id_key = "shared-services-account-id"
}
