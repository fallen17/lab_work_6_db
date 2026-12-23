use postgres::{Client, Error, SimpleQueryMessage};

fn count_simple_rows(messages: &[SimpleQueryMessage], print_rows: bool) -> usize {
    let mut count = 0;
    for msg in messages {
        if let SimpleQueryMessage::Row(row) = msg {
            count += 1;
            if print_rows {
                let c0 = row.get(0).unwrap_or("");
                let c1 = row.get(1).unwrap_or("");
                if row.len() >= 3 {
                    let c2 = row.get(2).unwrap_or("");
                    println!("  {} | {} | {}", c0, c1, c2);
                } else {
                    println!("  {} | {}", c0, c1);
                }
            }
        }
    }
    count
}

pub fn demo_injection_1_tautology(client: &mut Client, input: &str) -> Result<(), Error> {
    println!("Инъекция 1: тавтология OR '1'='1'");

    let vuln_sql = format!(
        "SELECT a.hostname, v.cve_id, v.severity \
         FROM findings f \
         JOIN assets a ON f.asset_id = a.id \
         JOIN vulnerabilities v ON f.vulnerability_id = v.id \
         WHERE v.severity = '{}';",
        input
    );
    let msgs = client.simple_query(&vuln_sql)?;
    println!("Уязвимый запрос, строк: {}", count_simple_rows(&msgs, false));

    let safe_sql = "
        SELECT a.hostname, v.cve_id, v.severity
        FROM findings f
        JOIN assets a ON f.asset_id = a.id
        JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE v.severity = $1;
    ";
    let rows = client.query(safe_sql, &[&input])?;
    println!("Защищённый запрос, строк: {}\n", rows.len());
    Ok(())
}

pub fn demo_injection_2_comment(client: &mut Client, input: &str) -> Result<(), Error> {
    println!("Инъекция 2: обход условия через комментарий");

    let vuln_sql = format!(
        "SELECT a.hostname, v.cve_id, f.status \
         FROM findings f \
         JOIN assets a ON f.asset_id = a.id \
         JOIN vulnerabilities v ON f.vulnerability_id = v.id \
         WHERE a.hostname = '{}' AND f.status = 'open';",
        input
    );
    let msgs = client.simple_query(&vuln_sql)?;
    println!("Уязвимый запрос:");
    let cnt = count_simple_rows(&msgs, true);
    println!("Всего строк: {}", cnt);

    let safe_sql = "
        SELECT a.hostname, v.cve_id, f.status
        FROM findings f
        JOIN assets a ON f.asset_id = a.id
        JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE a.hostname = $1 AND f.status = 'open';
    ";
    let rows = client.query(safe_sql, &[&input])?;
    println!("Защищённый запрос, строк: {}\n", rows.len());
    Ok(())
}

pub fn demo_injection_3_union_departments(client: &mut Client, input: &str) -> Result<(), Error> {
    println!("Инъекция 3: UNION SELECT из departments");

    let vuln_sql = format!(
        "SELECT hostname, status FROM assets WHERE hostname = '{}';",
        input
    );
    let msgs = client.simple_query(&vuln_sql)?;
    println!("Уязвимый запрос:");
    let cnt = count_simple_rows(&msgs, true);
    println!("Всего строк: {}", cnt);

    let safe_sql = "SELECT hostname, status FROM assets WHERE hostname = $1;";
    let rows = client.query(safe_sql, &[&input])?;
    println!("Защищённый запрос, строк: {}\n", rows.len());
    Ok(())
}

pub fn demo_injection_4_schema_recon(client: &mut Client, input: &str) -> Result<(), Error> {
    println!("Инъекция 4: разведка таблиц через information_schema");

    let vuln_sql = format!(
        "SELECT name, version FROM software WHERE name = '{}';",
        input
    );
    let msgs = client.simple_query(&vuln_sql)?;
    println!("Уязвимый запрос:");
    let cnt = count_simple_rows(&msgs, true);
    println!("Всего строк: {}", cnt);

    let safe_sql = "SELECT name, version FROM software WHERE name = $1;";
    let rows = client.query(safe_sql, &[&input])?;
    println!("Защищённый запрос, строк: {}\n", rows.len());
    Ok(())
}

pub fn demo_injection_5_stacked_update(client: &mut Client, input: &str) -> Result<(), Error> {
    println!("Инъекция 5: stacked-запрос UPDATE с откатом");

    {
        let mut txn = client.transaction()?;
        let vuln_sql = format!(
            "SELECT id, hostname FROM assets WHERE hostname = '{}';",
            input
        );
        txn.simple_query(&vuln_sql)?;
        let check = txn.query_one(
            "SELECT COUNT(*) FROM findings WHERE status = 'open';",
            &[],
        )?;
        let open_count: i64 = check.get(0);
        println!("Уязвимый запрос, открытых уязвимостей после UPDATE: {}", open_count);

        txn.rollback()?;
        println!("ROLLBACK: изменения отменены");
    }

    let safe_sql = "SELECT id, hostname FROM assets WHERE hostname = $1;";
    let rows = client.query(safe_sql, &[&input])?;
    println!("Защищённый запрос, строк: {} (UPDATE не выполнился)\n", rows.len());
    Ok(())
}
