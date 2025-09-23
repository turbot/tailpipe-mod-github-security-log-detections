locals {
  authentication_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Authentication"
    service = "GitHub/Authentication"
  })
}

benchmark "authentication_detections" {
  title       = "Authentication Detections"
  description = "This detection benchmark contains recommendations related to GitHub authentication events, focusing on MFA disablement, method removal, and recovery code regeneration to identify potential account compromise or weakened security."
  type        = "detection"
  children = [
    detection.login_failed_attempts,
    detection.login_from_unrecognized_device,
    detection.login_with_recovery_code,
    detection.mfa_disabled,
    detection.mfa_method_removed,
    detection.mfa_recovery_code_regenerated
  ]

  tags = merge(local.authentication_common_tags, {
    type = "Benchmark"
  })
}

detection "login_failed_attempts" {
  title           = "Login Failed Attempts"
  description     = "Detects multiple failed login attempts to a GitHub account. This may indicate brute force or credential stuffing attacks attempting to gain unauthorized access."
  documentation   = file("./detections/docs/login_failed_attempts.md")
  severity        = "high"
  query           = query.login_failed_attempts
  display_columns = local.detection_display_columns_user

  tags = merge(local.authentication_common_tags, {
    mitre_attack_ids = "TA0006:T1110"
  })
}

query "login_failed_attempts" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action = 'user.failed_login'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.authentication_common_tags
}

detection "login_with_recovery_code" {
  title           = "Login with Recovery Code"
  description     = "Detects when a GitHub account was accessed using a recovery code. While this may occur when a user loses access to their MFA device, attackers who obtain recovery codes can use them to bypass MFA and gain unauthorized access."
  documentation   = file("./detections/docs/login_with_recovery_code.md")
  severity        = "high"
  query           = query.login_with_recovery_code
  display_columns = local.detection_display_columns_user

  tags = merge(local.authentication_common_tags, {
    mitre_attack_ids = "TA0001:T1078.004"
  })
}

query "login_with_recovery_code" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action = 'user.two_factor_recover'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.authentication_common_tags
}

detection "login_from_unrecognized_device" {
  title           = "Login from Unrecognized Device"
  description     = "Detects when a GitHub account was accessed from a new or unrecognized device. While this may represent a legitimate user action, it can also indicate an attacker attempting to gain access from a previously unseen device."
  documentation   = file("./detections/docs/login_from_unrecognized_device.md")
  severity        = "high"
  query           = query.login_from_unrecognized_device
  display_columns = local.detection_display_columns_user

  tags = merge(local.authentication_common_tags, {
    mitre_attack_ids = "TA0001:T1078.004"
  })
}

query "login_from_unrecognized_device" {
  sql = <<-EOQ
    select
      ${local.detection_sql_resource_column_user_name}
    from
      github_security_log
    where
      action = 'user.login_from_unrecognized_device'
    order by
      tp_timestamp desc;
  EOQ

  tags = local.authentication_common_tags
}

detection "mfa_disabled" {
  title           = "MFA Disabled"
  description     = "Detects when a user disables multi-factor authentication (MFA) on their GitHub account. Disabling MFA weakens account security and may indicate an attacker attempting to maintain access with reduced detection risk."
  documentation   = file("./detections/docs/mfa_disabled.md")
  severity        = "high"
  query           = query.mfa_disabled
  display_columns = local.detection_display_columns_user

  tags = merge(local.authentication_common_tags, {
    mitre_attack_ids = "TA0005:T1562.001"
  })
}

query "mfa_disabled" {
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

  tags = local.authentication_common_tags
}

detection "mfa_method_removed" {
  title           = "MFA Factor Removed"
  description     = "Detects when a user removes a registered MFA factor (e.g., TOTP app, SMS number, or hardware security key) from their GitHub account. This may indicate an attacker attempting to weaken account protections or maintain persistent access with reduced detection risk."
  documentation   = file("./detections/docs/mfa_method_removed.md")
  severity        = "medium"
  query           = query.mfa_method_removed
  display_columns = local.detection_display_columns_user

  tags = merge(local.authentication_common_tags, {
    mitre_attack_ids = "TA0005:T1562.001"
  })
}

query "mfa_method_removed" {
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

  tags = local.authentication_common_tags
}

detection "mfa_recovery_code_regenerated" {
  title           = "MFA Recovery Codes Regenerated"
  description     = "Detects when a user regenerates their GitHub MFA recovery codes. While this may be legitimate account maintenance, it can also indicate an attacker attempting to secure persistent access by ensuring they have valid recovery codes."
  documentation   = file("./detections/docs/mfa_recovery_code_regenerated.md")
  severity        = "high"
  query           = query.mfa_recovery_code_regenerated
  display_columns = local.detection_display_columns_user

  tags = merge(local.authentication_common_tags, {
    mitre_attack_ids = "TA0003:T1098.001"
  })
}

query "mfa_recovery_code_regenerated" {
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

  tags = local.authentication_common_tags
}
