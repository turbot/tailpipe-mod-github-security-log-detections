locals {
  mitre_attack_v161_ta0006_t1110_common_tags = merge(local.mitre_attack_v161_ta0006_common_tags, {
    mitre_attack_technique_id = "T1110"
  })
}

benchmark "mitre_attack_v161_ta0006_t1110" {
  title         = "T1110 Brute Force"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0006_t1110.md")
  children = [
    benchmark.mitre_attack_v161_ta0006_t1110_001
  ]

  tags = local.mitre_attack_v161_ta0006_t1110_common_tags
}


benchmark "mitre_attack_v161_ta0006_t1110_001" {
  title         = "T1110.001 Brute Force: Password Guessing"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0006_t1110_001.md")
  children = [
    detection.failed_login_attempts
  ]

  tags = merge(local.mitre_attack_v161_ta0006_t1110_common_tags, {
    mitre_attack_technique_id = "T1110.001"
  })
}

