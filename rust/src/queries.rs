use postgres::{Client, Error};

pub fn print_open_critical_findings(client: &mut Client) -> Result<(), Error> {
    let sql = "
        SELECT d.code, a.hostname, v.cve_id, v.severity, v.cvss_score::text
        FROM findings f
        INNER JOIN assets a ON f.asset_id = a.id
        INNER JOIN departments d ON a.department_id = d.id
        INNER JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE f.status = 'open' AND v.severity IN ('high', 'critical')
        ORDER BY v.cvss_score DESC;
    ";

    println!("1. Открытые high/critical уязвимости");
    for row in client.query(sql, &[])? {
        let code: &str = row.get(0);
        let hostname: &str = row.get(1);
        let cve_id: &str = row.get(2);
        let severity: &str = row.get(3);
        let cvss: &str = row.get(4);
        println!("[{}] {} | {} | {} (CVSS: {})", code, hostname, cve_id, severity, cvss);
    }
    println!();
    Ok(())
}

pub fn find_assets_by_severity(client: &mut Client, severity: &str) -> Result<(), Error> {
    let sql = "
        SELECT a.hostname, a.ip_address::text, v.cve_id, f.status
        FROM findings f
        INNER JOIN assets a ON f.asset_id = a.id
        INNER JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE v.severity = $1
        ORDER BY a.hostname;
    ";

    println!("2. Находки с уровнем '{}'", severity);
    for row in client.query(sql, &[&severity])? {
        let hostname: &str = row.get(0);
        let ip: &str = row.get(1);
        let cve_id: &str = row.get(2);
        let status: &str = row.get(3);
        println!("{} ({}) | {} [{}]", hostname, ip, cve_id, status);
    }
    println!();
    Ok(())
}

pub fn print_department_stats(client: &mut Client) -> Result<(), Error> {
    let sql = "
        SELECT d.name, COUNT(f.id), ROUND(COALESCE(AVG(v.cvss_score), 0), 2)::text
        FROM departments d
        LEFT JOIN assets a ON d.id = a.department_id
        LEFT JOIN findings f ON a.id = f.asset_id
        LEFT JOIN vulnerabilities v ON f.vulnerability_id = v.id
        GROUP BY d.id, d.name
        ORDER BY COUNT(f.id) DESC;
    ";

    println!("3. Статистика по подразделениям");
    for row in client.query(sql, &[])? {
        let name: &str = row.get(0);
        let total: i64 = row.get(1);
        let avg_cvss: &str = row.get(2);
        println!("{} | уязвимостей: {} | средний CVSS: {}", name, total, avg_cvss);
    }
    println!();
    Ok(())
}

pub fn print_high_risk_departments(client: &mut Client) -> Result<(), Error> {
    let sql = "
        SELECT d.name, COUNT(f.id), ROUND(AVG(v.cvss_score), 2)::text
        FROM departments d
        INNER JOIN assets a ON d.id = a.department_id
        INNER JOIN findings f ON a.id = f.asset_id
        INNER JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE f.status IN ('open', 'in_progress')
        GROUP BY d.id, d.name
        HAVING AVG(v.cvss_score) > 7.5
        ORDER BY AVG(v.cvss_score) DESC;
    ";

    println!("4. Подразделения со средним CVSS > 7.5");
    for row in client.query(sql, &[])? {
        let name: &str = row.get(0);
        let active_issues: i64 = row.get(1);
        let avg_cvss: &str = row.get(2);
        println!("{} | активных: {} | средний CVSS: {}", name, active_issues, avg_cvss);
    }
    println!();
    Ok(())
}

pub fn print_server_software_map(client: &mut Client) -> Result<(), Error> {
    let sql = "
        SELECT
            a.hostname,
            a.ip_address::text,
            STRING_AGG(s.name || ' ' || s.version, ', ' ORDER BY s.name)
        FROM assets a
        INNER JOIN asset_software acs ON a.id = acs.asset_id
        INNER JOIN software s ON acs.software_id = s.id
        WHERE a.asset_type = 'server' AND a.status = 'active'
        GROUP BY a.id, a.hostname, a.ip_address
        ORDER BY a.hostname;
    ";

    println!("5. Установленное ПО на активных серверах");
    for row in client.query(sql, &[])? {
        let hostname: &str = row.get(0);
        let ip: &str = row.get(1);
        let software_list: &str = row.get(2);
        println!("{} ({}): {}", hostname, ip, software_list);
    }
    println!();
    Ok(())
}
