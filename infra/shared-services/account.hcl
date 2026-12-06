# The shared-services account's repo-chosen AWS profile. The owner defines it in the local AWS
# config (docs/account-bootstrap.md); the account ID and SSO details never appear in the repo.
#
# `account_id_key` names the confidential-values key that holds the account's expected ID, which
# root.hcl's account guard compares the profile's real account with.
locals {
  profile        = "k8sht-shared-services"
  account_id_key = "shared-services-account-id"
}
