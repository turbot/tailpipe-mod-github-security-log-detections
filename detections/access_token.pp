locals {
  access_token_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Access Token"
    service = "GitHub/AccessToken"
  })
}

benchmark "access_token_detections" {
  title       = "Access Token Detections"
  description = "This detection benchmark contains recommendations related to GitHub OAuth access token events, focusing on authorization creation and deletion to identify potential persistence, misuse, or unauthorized removal of application access."
  type        = "detection"
  children = [
    detection.oauth_app_authorization_created,
    detection.oauth_app_authorization_destroyed
  ]

  tags = merge(local.access_token_common_tags, {
    type = "Benchmark"
  })
}

detection "oauth_app_authorization_created" {
  title           = "OAuth App Authorization Created"
  description     = "Detects when a new OAuth App authorization was created in GitHub. While this may represent a legitimate integration with third-party services, attackers may authorize malicious applications to gain persistent access to repositories, issues, or other organizational data.."
  documentation   = file("./detections/docs/oauth_app_authorization_created.md")
  severity        = "medium"
  query           = query.oauth_app_authorization_created
  display_columns = local.detection_display_columns_user

  tags = merge(local.access_token_common_tags, {
    mitre_attack_ids = "TA0003:T1098.001"
  })
}

query "oauth_app_authorization_created" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action = 'oauth_authorization.create'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.access_token_common_tags
}

detection "oauth_app_authorization_destroyed" {
  title           = "OAuth App Authorization Destroyed"
  description     = "Detects when an OAuth App authorization is deleted in GitHub. While this may represent legitimate cleanup, attackers may also remove authorizations to cover their tracks, disrupt integrations, or evade monitoring."
  documentation   = file("./detections/docs/oauth_app_authorization_destroyed.md")
  severity        = "medium"
  query           = query.oauth_app_authorization_destroyed
  display_columns = local.detection_display_columns_user

  tags = merge(local.access_token_common_tags, {
    mitre_attack_ids = "TA0003:T1098.001"
  })
}

query "oauth_app_authorization_destroyed" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action = 'oauth_authorization.destroy'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.access_token_common_tags
}