mod "github_security_log_detections" {
  # hub metadata
  title         = "GitHub Security Log Detections"
  description   = "Run detections and view dashboards for your GitHub security logs to monitor and analyze activity across your GitHub organizations and repositories using Powerpipe and Tailpipe."
  color         = "#191717"
  documentation = file("./docs/index.md")
  icon          = "/images/mods/turbot/github-security-log-detections.svg"
  categories    = ["dashboard", "detections", "github", "software development"]
  database      = var.database

  opengraph {
    title       = "Powerpipe Mod for GitHub Security Log Detections"
    description = "Run detections and view dashboards for your GitHub security logs to monitor and analyze activity across your GitHub organizations and repositories using Powerpipe and Tailpipe."
    image       = "/images/mods/turbot/github-security-log-detections-social-graphic.png"
  }
}
