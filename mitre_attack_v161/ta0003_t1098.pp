locals {
  mitre_attack_v161_ta0003_t1098_common_tags = merge(local.mitre_attack_v161_ta0003_common_tags, {
    mitre_attack_technique_id = "T1098"
  })
}

benchmark "mitre_attack_v161_ta0003_t1098" {
  title         = "T1098 Account Manipulation"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0003_t1098.md")
  children = [
    benchmark.mitre_attack_v161_ta0003_t1098_004,
    benchmark.mitre_attack_v161_ta0003_t1098_001,
  ]

  tags = local.mitre_attack_v161_ta0003_t1098_common_tags
}

benchmark "mitre_attack_v161_ta0003_t1098_001" {
  title         = "T1098.001 Account Manipulation: Additional Cloud Credentials"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0003_t1098_001.md")
  children = [
    detection.account_mfa_recovery_code_regenerated,
    detection.account_password_changed,
    detection.account_email_added,
    detection.account_email_removed,
    detection.oauth_app_authorization_created,
    detection.ssh_key_created,
    detection.ssh_key_deleted,
    detection.personal_access_token_created,
  ]

  tags = local.mitre_attack_v161_ta0003_t1098_common_tags
}

benchmark "mitre_attack_v161_ta0003_t1098_004" {
  title         = "T1098.004 Account Manipulation: SSH Authorized Keys"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0003_t1098_004.md")
  children = [
 
  ]

  tags = local.mitre_attack_v161_ta0003_t1098_common_tags
}
