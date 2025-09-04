dashboard "security_log_activity_dashboard" {
  title         = "GitHub Security Log Activity Dashboard"
  #documentation = file("./dashboards/docs/security_log_activity_dashboard.md")

  tags = {
    type    = "Dashboard"
    service = "GitHub/SecurityLog"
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
      title = "Top 10 Source IPs"
      query = query.security_log_events_by_source_ip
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

query "security_log_events_by_source_ip" {
  title       = "Top 10 Source IPs"
  description = "List the top 10 source IPs by frequency."

  sql = <<-EOQ
    select
      tp_source_ip as "Source IP",
      count(*) as "Events"
    from
      github_security_log
    where
      tp_source_ip is not null
    group by
      tp_source_ip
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
      date_trunc('day', created_at) as "Day",
      count(*) as "Failed Logins"
    from
      github_security_log
    where
      action = 'user.failed_login'
    group by
      1
    order by
      1;
  EOQ

  tags = {
    folder = "SecurityLog"
  }
}
