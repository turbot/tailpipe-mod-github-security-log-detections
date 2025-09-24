locals {
  account_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Account"
    service = "GitHub/Account"
  })
}

benchmark "account_detections" {
  title       = "Account Detections"
  description = "This detection benchmark contains recommendations related to GitHub account events, focusing on password changes and other account modifications to identify potential compromise, persistence, or unauthorized access."
  type        = "detection"
  children = [
    detection.account_password_changed
  ]

  tags = merge(local.account_common_tags, {
    type = "Benchmark"
  })
}

detection "account_password_changed" {
  title           = "Account Password Changed"
  description     = "Detects when the password for a GitHub account was changed. While this may be legitimate account maintenance, an attacker may change the password after compromising an account to establish persistence or lock out the legitimate user."
  documentation   = file("./detections/docs/account_password_changed.md")
  severity        = "high"
  query           = query.account_password_changed
  display_columns = local.detection_display_columns_user

  tags = merge(local.account_common_tags, {
    mitre_attack_ids = "TA0003:T1098"
  })
}

query "account_password_changed" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action = 'user.change_password'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.account_common_tags
}

