locals {
  mitre_attack_v161_ta0005_t1556_common_tags = merge(local.mitre_attack_v161_ta0005_common_tags, {
    mitre_attack_technique_id = "T1556"
  })
}

benchmark "mitre_attack_v161_ta0005_t1556" {
  title         = "T1556 Modify Authentication Process"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0005_t1556.md")
  children = [
    benchmark.mitre_attack_v161_ta0005_t1556_004,
  ]

  tags = local.mitre_attack_v161_ta0005_t1556_common_tags
}

benchmark "mitre_attack_v161_ta0005_t1556_004" {
  title         = "T1556.004 Modify Authentication Process: Network Device Authentication"
  type          = "detection"
  #documentation = file("./mitre_attack_v161/docs/ta0005_t1556_004.md")
  children = [
    detection.gpg_key_created,
    detection.gpg_key_deleted,
  ]

  tags = merge(local.mitre_attack_v161_ta0005_t1556_common_tags, {
    mitre_attack_technique_id = "T1556.004"
  })
}
