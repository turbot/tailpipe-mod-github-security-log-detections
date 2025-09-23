dashboard "activity_dashboard" {
  title         = "GitHub Security Log Activity Dashboard"
  documentation = file("./dashboards/docs/activity_dashboard.md")

  tags = {
    type    = "Dashboard"
    service = "GitHub/Account"
  }

  container {
    # Summary metrics
    card {
      query = query.activity_dashboard_total_events
      width = 2
    }

    card {
      query = query.activity_dashboard_failed_logins
      width = 2
    }

    card {
      query = query.activity_dashboard_mfa_events
      width = 2
    }
  }

  container {
    chart {
      title = "Top 10 Events by Action"
      query = query.activity_dashboard_events_by_action
      type  = "column"
      width = 6
    }

    chart {
      title = "MFA Activity"
      query = query.activity_dashboard_mfa_event_trends
      type  = "column"
      width = 6
    }

    chart {
      title = "Failed Login Attempts Over Time"
      query = query.activity_dashboard_failed_login_trends
      type  = "line"
      width = 6
    }

    chart {
      title = "Integration Activity"
      query = query.activity_dashboard_integration_summary
      type  = "column"
      width = 6
    }
  }
}

query "activity_dashboard_total_events" {
  title       = "Log Count"
  description = "Count the total security log entries."

  sql = <<-EOQ
    select
      count(*) as "Total Events"
    from
      github_security_log;
  EOQ

  tags = {
    folder = "Account"
  }
}

query "activity_dashboard_failed_logins" {
  title       = "Failed Login Attempts"
  description = "Count failed login attempts in the last 30 days."

  sql = <<-EOQ
    select
      count(*) as "Failed Logins"
    from
      github_security_log
    where
      action = 'user.failed_login';
  EOQ

  tags = {
    folder = "Account"
  }
}

query "activity_dashboard_mfa_events" {
  title       = "MFA Events"
  description = "Count MFA-related events (enabled, disabled, factor changes)."

  sql = <<-EOQ
    select
      count(*) as "MFA Events"
    from
      github_security_log
    where
      action like 'two_factor_authentication.%';
  EOQ

  tags = {
    folder = "Account"
  }
}

query "activity_dashboard_events_by_action" {
  title       = "Top 10 Events by Action"
  description = "Group security log events by action type."

  sql = <<-EOQ
    select
      action as "Action",
      count(*) as "Events"
    from
      github_security_log
    group by
      action
    order by
      "Events" desc
    limit 10;
  EOQ

  tags = {
    folder = "Account"
  }
}

query "activity_dashboard_mfa_event_trends" {
  title       = "MFA Events Over Time"
  description = "Show MFA-related events over time."

  sql = <<-EOQ
    select
      action,
      count(*) as total_events
    from
      github_security_log
    where
      action like 'two_factor_authentication.%'
    group by
      action
    order by
      total_events desc;
  EOQ

  tags = {
    folder = "Account"
  }
}

query "activity_dashboard_failed_login_trends" {
  title       = "Failed Login Attempts Over Time"
  description = "Track failed login attempts over time."

  sql = <<-EOQ
    select
      date_trunc('hour', created_at) as "Hour",
      count(*) as "Failed Logins"
    from
      github_security_log
    where
      action = 'user.failed_login'
    group by
     "Hour"
    order by
      "Hour" DESC;
  EOQ

  tags = {
    folder = "Account"
  }
}

query "activity_dashboard_integration_summary" {
  title       = "Integration Activity"
  description = "Summarizes security log events grouped by integration, including total events, unique users, and last activity."

  sql = <<-EOQ
    select
      integration,
      count(*) as total_events
    from
      github_security_log
    where
      integration IS NOT NULL
    group by
      integration
    order by
      total_events DESC;
  EOQ

  tags = {
    folder = "Account"
  }
}
