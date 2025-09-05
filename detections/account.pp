locals {
  account_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Account"
    service = "GitHub/Account"
  })
}

benchmark "account_detections" {
  title       = "Account Detections"
  description = "This detection benchmark contains recommendations related to GitHub Account."
  type        = "detection"
  children = [
    detection.account_password_changed,
    detection.account_email_added,
    detection.account_email_removed
  ]

  tags = merge(local.account_common_tags, {
    type = "Benchmark"
  })
}

detection "account_password_changed" {
  title           = "Account Password Changed"
  description     = "Detects when the password for a GitHub account is changed. While this may be legitimate account maintenance, an attacker may change the password after compromising an account to establish persistence or lock out the legitimate user."
  #documentation   = file("./detections/docs/account_password_changed.md")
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
      action = 'user.change_password';
  EOQ

  tags = local.account_common_tags
}

detection "account_email_added" {
  title           = "Account Email Added"
  description     = "Detects when a new email address is added to a GitHub account. While this may be legitimate account maintenance, attackers may add their own email addresses to receive password reset links or establish persistence."
  #documentation   = file("./detections/docs/account_password_changed.md")
  severity        = "high"
  query           = query.account_email_added
  display_columns = local.detection_display_columns_user

  tags = merge(local.account_common_tags, {
    mitre_attack_ids = "TA0003:T1098"
  })
}

query "account_email_added" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_email}
    from
      github_security_log
    where
      action = 'user.add_email';
  EOQ

  tags = local.account_common_tags
}

detection "account_email_removed" {
  title           = "Account Email Removed"
  description     = "Detects when an email address is removed from a GitHub account. While this may be legitimate account maintenance, attackers may remove trusted email addresses to prevent the legitimate user from receiving security alerts or password reset emails, thereby establishing persistence."
  #documentation   = file("./detections/docs/account_email_removed.md")
  severity        = "high"
  query           = query.account_email_removed
  display_columns = local.detection_display_columns_user

  tags = merge(local.account_common_tags, {
    mitre_attack_ids = "TA0003:T1098"
  })
}

query "account_email_removed" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_email}
    from
      github_security_log
    where
      action = 'user.remove_email';
  EOQ

  tags = local.account_common_tags
}
