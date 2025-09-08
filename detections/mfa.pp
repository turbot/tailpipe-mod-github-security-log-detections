locals {
  mfa_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Authentication"
    service = "GitHub/Authentication"
  })
}

benchmark "mfa_detections" {
  title       = "MFA Detections"
  description = "This detection benchmark contains recommendations related to GitHub fine-grained personal access tokens."
  type        = "detection"
  children = [
    detection.account_mfa_disabled,
    detection.account_mfa_factor_removed,
    detection.account_mfa_recovery_code_regenerated
  ]

  tags = merge(local.mfa_common_tags, {
    type = "Benchmark"
  })
}

detection "account_mfa_disabled" {
  title           = "MFA Disabled"
  description     = "Detects when a user disables multi-factor authentication (MFA) on their GitHub account. Disabling MFA weakens account security and may indicate an attacker attempting to maintain access with reduced detection risk."
  #documentation   = file("./detections/docs/account_mfa_disabled.md")
  severity        = "high"
  query           = query.account_mfa_disabled
  display_columns = local.detection_display_columns_user

  tags = merge(local.mfa_common_tags, {
    mitre_attack_ids = "TA0006:T1078.004"
  })
}

query "account_mfa_disabled" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action in ('two_factor_authentication.disabled')
    order by
      tp_timestamp desc;
  EOQ

  tags = local.mfa_common_tags
}

detection "account_mfa_factor_removed" {
  title           = "Account MFA Factor Removed"
  description     = "Detects when a user removes a registered MFA factor (e.g., TOTP app, SMS number, or hardware security key) from their GitHub account. This may indicate an attacker attempting to weaken account protections or maintain persistent access with reduced detection risk."
   #documentation   = file("./detections/docs/account_mfa_factor_removed.md")
  severity        = "high"
  query           = query.account_mfa_factor_removed
  display_columns = local.detection_display_columns_user

  tags = merge(local.mfa_common_tags, {
    mitre_attack_ids = "TA0005:T1562.001"
  })
}

query "account_mfa_factor_removed" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action in ('two_factor_authentication.remove_factor')
    order by
      tp_timestamp desc;
  EOQ

  tags = local.mfa_common_tags
}

detection "account_mfa_recovery_code_regenerated" {
  title           = "Account MFA Recovery Codes Regenerated"
  description     = "Detects when a user regenerates their GitHub MFA recovery codes. While this may be legitimate account maintenance, it can also indicate an attacker attempting to secure persistent access by ensuring they have valid recovery codes."
  #documentation   = file("./detections/docs/account_mfa_recovery_code_regenerated.md")
  severity        = "medium"
  query           = query.account_mfa_recovery_code_regenerated
  display_columns = local.detection_display_columns_user

  tags = merge(local.mfa_common_tags, {
    mitre_attack_ids = "TA0003:T1098.001"
  })
}

query "account_mfa_recovery_code_regenerated" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action in ('two_factor_authentication.recovery_codes_regenerated')
    order by
      tp_timestamp desc;
  EOQ

  tags = local.mfa_common_tags
}