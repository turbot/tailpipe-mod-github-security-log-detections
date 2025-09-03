benchmark "security_log_detections" {
  title       = "Security Log Detections"
  description = "This detection benchmark contains recommendations when scanning security logs."
  type        = "detection"
  children = [
    benchmark.mfa_detections,
    benchmark.gpg_key_detections,
    benchmark.personal_access_token_detections,
    benchmark.login_detections,
    benchmark.ssh_key_detections,
    benchmark.account_detections,
    benchmark.oauth_app_detections,
  ]

  tags = merge(local.github_security_log_detections_common_tags, {
    type = "Benchmark"
  })
}
