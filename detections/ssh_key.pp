locals {
  ssh_key_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "SSH Key"
    service = "GitHub/SSH Key"
  })
}

benchmark "ssh_key_detections" {
  title       = "SSH Key Detections"
  description = "This detection benchmark contains recommendations related to GitHub SSH key events, focusing on key creation and deletion to identify potential persistence, impersonation, or unauthorized removal of SSH keys."
  type        = "detection"
  children = [
    detection.ssh_key_created,
    detection.ssh_key_deleted
  ]

  tags = merge(local.ssh_key_common_tags, {
    type = "Benchmark"
  })
}

detection "ssh_key_created" {
  title           = "SSH Key Created"
  description     = "Detects when a new SSH key was added to a GitHub account. While commonly used to enable secure repository access, attackers may add their own SSH keys to maintain persistence or unauthorized access."
  documentation   = file("./detections/docs/ssh_key_created.md")
  severity        = "medium"
  query           = query.ssh_key_created
  display_columns = local.detection_display_columns_user

  tags = merge(local.ssh_key_common_tags, {
    mitre_attack_ids = "TA0003:T1098.001"
  })
}

query "ssh_key_created" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_ssh_key}
    from
      github_security_log
    where
      action = 'public_key.create'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.ssh_key_common_tags
}

detection "ssh_key_deleted" {
  title           = "SSH Key Deleted"
  description     = "Detects when an SSH key was deleted from a GitHub account. While this may be part of normal key rotation, attackers may delete trusted SSH keys to remove legitimate access or evade detection."
  #documentation   = file("./detections/docs/ssh_key_deleted.md")
  severity        = "medium"
  query           = query.ssh_key_deleted
  display_columns = local.detection_display_columns_user

  tags = merge(local.ssh_key_common_tags, {
    mitre_attack_ids = "TA0005:T1098"
  })
}

query "ssh_key_deleted" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_ssh_key}
    from
      github_security_log
    where
      action  = 'public_key.delete'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.ssh_key_common_tags
}
