locals {
  mitre_attack_v161_ta0005_t1070_common_tags = merge(local.mitre_attack_v161_ta0005_common_tags, {
    mitre_attack_technique_id = "T1070"
  })
}

benchmark "mitre_attack_v161_ta0005_t1070" {
  title         = "T1070 Indicator Removal"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0005_t1070.md")
  children = [
    benchmark.mitre_attack_v161_ta0005_t1070_004
  ]

  tags = local.mitre_attack_v161_ta0005_t1070_common_tags
}


benchmark "mitre_attack_v161_ta0005_t1070_004" {
  title         = "T1070.004 Indicator Removal: File Deletion"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0005_t1070_004.md")
  children = [
    detection.personal_access_token_deleted
  ]

  tags = merge(local.mitre_attack_v161_ta0005_t1070_common_tags, {
    mitre_attack_technique_id = "T1070.004"
  })
}
