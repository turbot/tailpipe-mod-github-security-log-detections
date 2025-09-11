locals {
  personal_access_token_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Personal Access Token"
    service = "GitHub/PersonalAccessToken"
  })
}

benchmark "personal_access_token_detections" {
  title       = "Personal Access Token Detections"
  description = "This detection benchmark contains recommendations related to GitHub fine-grained personal access token events to identify potential persistence, misuse, or unauthorized access."
  type        = "detection"
  children = [
    detection.personal_access_token_access_granted
  ]

  tags = merge(local.personal_access_token_common_tags, {
    type = "Benchmark"
  })
}

detection "personal_access_token_access_granted" {
  title           = "Personal Access Token Access Granted"
  description     = "Detect when a GitHub fine-grained personal access token (PAT) was granted access, potentially granting access to repositories, actions, or APIs."
  documentation   = file("./detections/docs/personal_access_token_access_granted.md")
  severity        = "medium"
  query           = query.personal_access_token_access_granted
  display_columns = local.detection_display_columns_user

  tags = merge(local.personal_access_token_common_tags, {
    mitre_attack_ids = "TA0003:T1098.001"
  })
}

query "personal_access_token_access_granted" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_personal_access_token_name}
    from
      github_security_log
    where
      action in ('personal_access_token.access_granted')
    order by
      tp_timestamp desc;
  EOQ

  tags = local.personal_access_token_common_tags
}
