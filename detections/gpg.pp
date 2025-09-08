locals {
  gpg_key_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Authentication"
    service = "GitHub/Authentication"
  })
}

benchmark "gpg_key_detections" {
  title       = "GPG Key Detections"
  description = "This detection benchmark contains recommendations related to GitHub fine-grained personal access tokens."
  type        = "detection"
  children = [
    detection.gpg_key_created,
    detection.gpg_key_deleted
  ]

  tags = merge(local.gpg_key_common_tags, {
    type = "Benchmark"
  })
}

detection "gpg_key_created" {
  title           = "GPG Key Created"
  description     = "Detects when a new GPG key is created in GitHub. While typically used for commit signing, attackers may add their own GPG keys to impersonate trusted developers or evade detection through signed commits."
  #documentation   = file("./detections/docs/gpg_key_created.md")
  severity        = "medium"
  query           = query.gpg_key_created
  display_columns = local.detection_display_columns_user

  tags = merge(local.gpg_key_common_tags, {
    mitre_attack_ids = "TA0005:T1556.004"
  })
}

query "gpg_key_created" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_ssh_key}
    from
      github_security_log
    where
      action = 'gpg_key.create'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.gpg_key_common_tags
}

detection "gpg_key_deleted" {
  title           = "GPG Key Deleted"
  description     = "Detects when a GPG key is deleted from a GitHub account. While this may be legitimate key rotation or cleanup, attackers may delete trusted GPG keys to disable commit verification or evade detection of unauthorized code changes."
  #documentation   = file("./detections/docs/gpg_key_deleted.md")
  severity        = "medium"
  query           = query.gpg_key_deleted
  display_columns = local.detection_display_columns_user

  tags = merge(local.gpg_key_common_tags, {
    mitre_attack_ids = "TA0005:T1556.004"
  })
}

query "gpg_key_deleted" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_ssh_key}
    from
      github_security_log
    where
      action  = 'gpg_key.destroy'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.gpg_key_common_tags
}
