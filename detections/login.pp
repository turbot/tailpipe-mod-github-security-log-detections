locals {
  login_common_tags = merge(local.github_security_log_detections_common_tags, {
    folder  = "Authentication"
    service = "GitHub/Authentication"
  })
}

benchmark "login_detections" {
  title       = "Login Detections"
  description = "This detection benchmark contains recommendations related to GitHub fine-grained personal access tokens."
  type        = "detection"
  children = [
    detection.login_failed_attempts,
    detection.login_with_recovery_code,
    detection.login_from_unrecognized_device
  ]

  tags = merge(local.login_common_tags, {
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

  tags = merge(local.login_common_tags, {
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
      action = 'user.failed_login';
  EOQ

  tags = local.login_common_tags
}

detection "login_with_recovery_code" {
  title           = "Login with Recovery Code"
  description     = "Detects when a GitHub account was accessed using a recovery code. While this may occur when a user loses access to their MFA device, attackers who obtain recovery codes can use them to bypass MFA and gain unauthorized access."
  #documentation   = file("./detections/docs/login_with_recovery_code.md")
  severity        = "high"
  query           = query.login_with_recovery_code
  display_columns = local.detection_display_columns_user

  tags = merge(local.login_common_tags, {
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
      action = 'user.two_factor_recover';
  EOQ

  tags = local.login_common_tags
}

detection "login_from_unrecognized_device" {
  title           = "Login from Unrecognized Device"
  description     = "Detects when a GitHub account was accessed from a new or unrecognized device. While this may represent a legitimate user action, it can also indicate an attacker attempting to gain access from a previously unseen device."
  documentation   = file("./detections/docs/login_from_unrecognized_device.md")
  severity        = "high"
  query           = query.login_from_unrecognized_device
  display_columns = local.detection_display_columns_user

  tags = merge(local.login_common_tags, {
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
      action = 'user.login_from_unrecognized_device';
  EOQ

  tags = local.login_common_tags
}
