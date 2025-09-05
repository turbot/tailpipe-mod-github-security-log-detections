dashboard "security_log_activity_dashboard" {
  title         = "GitHub Security Log Activity Dashboard"
  #documentation = file("./dashboards/docs/security_log_activity_dashboard.md")

  tags = {
    type    = "Dashboard"
    service = "GitHub/Account"
  }

  container {
    # Summary metrics
    card {
      query = query.security_log_total_events
      width = 2
    }

    card {
      query = query.security_log_unique_actors
      width = 2
    }

    card {
      query = query.security_log_failed_logins
      width = 2
    }

    card {
      query = query.security_log_mfa_events
      width = 2
    }
  }

  container {
    chart {
      title = "Events by Action"
      query = query.security_log_events_by_action
      type  = "bar"
      width = 6
    }

    chart {
      title = "Top 10 Actors"
      query = query.security_log_events_by_actor
      type  = "table"
      width = 6
    }

    chart {
      title = "MFA-Related Events"
      query = query.security_log_mfa_event_trends
      type  = "line"
      width = 6
    }

    chart {
      title = "Failed Login Attempts Over Time"
      query = query.security_log_failed_login_trends
      type  = "line"
      width = 6
    }

    chart {
      title = "OAuth Access Token Lifecycle"
      query = query.oauth_access_token_lifecycle_chart
      type  = "line"
      width = 6
    }

    chart {
      title = "Integration Activity (GitHub Security Log)"
      query = query.security_log_integration_summary
      type  = "bar"
      width = 6
    }

    chart {
      title = "Events by User Agent"
      query = query.security_log_events_by_user_agent
      type  = "bar"
      width = 12
    }

  }
}

# ----------------------
# Query definitions
# ----------------------

query "security_log_total_events" {
  title       = "Security Log Count"
  description = "Count the total security log entries."

  sql = <<-EOQ
    select
      count(*) as "Total Events"
    from
      github_security_log;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "security_log_unique_actors" {
  title       = "Unique Actors"
  description = "Count distinct actors in the security log."

  sql = <<-EOQ
    select
      count(distinct actor) as "Unique Actors"
    from
      github_security_log;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "security_log_failed_logins" {
  title       = "Failed Login Attempts"
  description = "Count failed login attempts in the last 30 days."

  sql = <<-EOQ
    select
      count(*) as "Failed Logins"
    from
      github_security_log
    where
      action = 'user.failed_login'
      and created_at > (now()::timestamp - INTERVAL 30 DAY);
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "security_log_mfa_events" {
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
    folder = "SecurityLog"
  }
}

query "security_log_events_by_action" {
  title       = "Events by Action"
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
      count(*) desc
    limit 15;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "security_log_events_by_actor" {
  title       = "Top 10 Actors"
  description = "List the top 10 actors by security log activity."

  sql = <<-EOQ
    select
      actor as "Actor",
      count(*) as "Events"
    from
      github_security_log
    where
      actor is not null
    group by
      actor
    order by
      count(*) desc
    limit 10;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "security_log_mfa_event_trends" {
  title       = "MFA Events Over Time"
  description = "Show MFA-related events over time."

  sql = <<-EOQ
    select
      date_trunc('day', created_at) as "Day",
      count(*) as "MFA Events"
    from
      github_security_log
    where
      action like 'two_factor_authentication.%'
    group by
      1
    order by
      1;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "security_log_failed_login_trends" {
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
     hour
    order by
      hour DESC;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "oauth_access_token_lifecycle_chart" {
  title       = "OAuth Access Token Lifecycle"
  description = "OAuth token lifecycle chart over time"

  sql = <<-EOQ
    select
      date_trunc('day', created_at) as date,
      action,
      count(*) as event_count
    from github_security_log
    where
      action LIKE 'oauth_access%'
    group by
      date, action
    order by
      date DESC;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}

query "security_log_integration_summary" {
  title       = "Integration Activity"
  description = "Summarizes security log events grouped by integration, including total events, unique users, and last activity."

  sql = <<-EOQ
    select
      integration,
      count(*) as total_events,
      count(distinct user_id) as unique_users,
      max(created_at) as last_activity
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
    folder = "SecurityLog"
  }
}

query "security_log_events_by_user_agent" {
  title       = "Events by User Agent"
  description = "Breakdown of security log events by user agent."

  sql = <<-EOQ
    select
      user_agent as "User Agent",
      count(*) as "Events"
    from
      github_security_log
    where
      user_agent is not null
    group by
      user_agent
    order by
      count(*) desc
    limit 10;
  EOQ

  tags = { folder = "SecurityLog" }
}