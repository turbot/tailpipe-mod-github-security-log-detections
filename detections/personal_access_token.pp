locals {
  personal_access_token_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Personal Access Token"
    service = "GitHub/PersonalAccessToken"
  })
}

benchmark "personal_access_token_detections" {
  title       = "Personal Access Token Detections"
  description = "This detection benchmark contains recommendations related to GitHub fine-grained personal access tokens."
  type        = "detection"
  children = [
    detection.personal_access_token_created,
    detection.personal_access_token_deleted
  ]

  tags = merge(local.personal_access_token_common_tags, {
    type = "Benchmark"
  })
}

detection "personal_access_token_created" {
  title           = "Personal Access Token Created"
  description     = "Detects when a GitHub fine-grained Personal Access Token (PAT) is created. Attackers may abuse PATs to establish persistence or maintain access to repositories, workflows, or the GitHub API."
  #documentation   = file("./detections/docs/personal_access_token_created.md")
  severity        = "medium"
  query           = query.personal_access_token_created
  display_columns = local.detection_display_columns_user

  tags = merge(local.personal_access_token_common_tags, {
    mitre_attack_ids = "TA0003:T1078.004"
  })
}

query "personal_access_token_created" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_personal_access_token_name}
    from
      github_security_log
    where
      action in ('personal_access_token.create')
    order by
      tp_timestamp desc;
  EOQ

  tags = local.personal_access_token_common_tags
}

detection "personal_access_token_deleted" {
  title           = "Personal Access Token Deleted"
  description     = "Detects when a GitHub fine-grained Personal Access Token (PAT) is deleted. This may be legitimate user activity, but attackers may also delete tokens to disrupt automation or evade detection by removing evidence of malicious access."
  #documentation   = file("./detections/docs/personal_access_token_created.md")
  severity        = "medium"
  query           = query.personal_access_token_deleted
  display_columns = local.detection_display_columns_user

  tags = merge(local.personal_access_token_common_tags, {
    mitre_attack_ids = "TA0005:T1070.004"
  })
}

query "personal_access_token_deleted" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_personal_access_token_name}
    from
      github_security_log
    where
      action in ('personal_access_token.destroy')
    order by
      tp_timestamp desc;
  EOQ

  tags = local.personal_access_token_common_tags
}
