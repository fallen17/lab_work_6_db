#include "queries.h"

#include <cstdint>
#include <iostream>

void printOpenCriticalFindings(pqxx::connection& conn) {
    pqxx::read_transaction txn(conn);
    const std::string sql = R"(
        SELECT d.code, a.hostname, v.cve_id, v.severity, v.cvss_score
        FROM findings f
        INNER JOIN assets a ON f.asset_id = a.id
        INNER JOIN departments d ON a.department_id = d.id
        INNER JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE f.status = 'open' AND v.severity IN ('high', 'critical')
        ORDER BY v.cvss_score DESC;
    )";

    pqxx::result res = txn.exec(sql);
    std::cout << "1. Открытые high/critical уязвимости\n";
    for (const auto& row : res) {
        std::cout << "[" << row[0].c_str() << "] "
                  << row[1].c_str() << " | "
                  << row[2].c_str() << " | "
                  << row[3].c_str() << " (CVSS: " << row[4].c_str() << ")\n";
    }
    std::cout << "\n";
}

void findAssetsBySeverity(pqxx::connection& conn, const std::string& severity) {
    pqxx::read_transaction txn(conn);
    const std::string sql = R"(
        SELECT a.hostname, a.ip_address, v.cve_id, f.status
        FROM findings f
        INNER JOIN assets a ON f.asset_id = a.id
        INNER JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE v.severity = $1
        ORDER BY a.hostname;
    )";

    pqxx::result res = txn.exec_params(sql, severity);
    std::cout << "2. Находки с уровнем '" << severity << "'\n";
    for (const auto& row : res) {
        std::cout << row[0].c_str() << " (" << row[1].c_str() << ") - "
                  << row[2].c_str() << " [" << row[3].c_str() << "]\n";
    }
    std::cout << "\n";
}

void printDepartmentStats(pqxx::connection& conn) {
    pqxx::read_transaction txn(conn);
    const std::string sql = R"(
        SELECT d.name, COUNT(f.id) AS total, ROUND(COALESCE(AVG(v.cvss_score), 0), 2) AS avg_cvss
        FROM departments d
        LEFT JOIN assets a ON d.id = a.department_id
        LEFT JOIN findings f ON a.id = f.asset_id
        LEFT JOIN vulnerabilities v ON f.vulnerability_id = v.id
        GROUP BY d.id, d.name
        ORDER BY total DESC;
    )";

    pqxx::result res = txn.exec(sql);
    std::cout << "3. Статистика по подразделениям\n";
    for (const auto& row : res) {
        int64_t total = row[1].as<int64_t>();
        std::cout << row[0].c_str() << " -> уязвимостей: " << total
                  << ", средний CVSS: " << row[2].c_str() << "\n";
    }
    std::cout << "\n";
}

void printHighRiskDepartments(pqxx::connection& conn) {
    pqxx::read_transaction txn(conn);
    const std::string sql = R"(
        SELECT d.name, COUNT(f.id) AS active_issues, ROUND(AVG(v.cvss_score), 2) AS avg_cvss
        FROM departments d
        INNER JOIN assets a ON d.id = a.department_id
        INNER JOIN findings f ON a.id = f.asset_id
        INNER JOIN vulnerabilities v ON f.vulnerability_id = v.id
        WHERE f.status IN ('open', 'in_progress')
        GROUP BY d.id, d.name
        HAVING AVG(v.cvss_score) > 7.5
        ORDER BY avg_cvss DESC;
    )";

    pqxx::result res = txn.exec(sql);
    std::cout << "4. Подразделения со средним CVSS > 7.5 (HAVING)\n";
    for (const auto& row : res) {
        std::cout << row[0].c_str() << " | активных: " << row[1].c_str()
                  << " | средний CVSS: " << row[2].c_str() << "\n";
    }
    std::cout << "\n";
}

void printServerSoftwareMap(pqxx::connection& conn) {
    pqxx::read_transaction txn(conn);
    const std::string sql = R"(
        SELECT
            a.hostname,
            a.ip_address,
            STRING_AGG(s.name || ' ' || s.version, ', ' ORDER BY s.name) AS installed_software
        FROM assets a
        INNER JOIN asset_software acs ON a.id = acs.asset_id
        INNER JOIN software s ON acs.software_id = s.id
        WHERE a.asset_type = 'server' AND a.status = 'active'
        GROUP BY a.id, a.hostname, a.ip_address
        ORDER BY a.hostname;
    )";

    pqxx::result res = txn.exec(sql);
    std::cout << "5. Установленное ПО на активных серверах (STRING_AGG)\n";
    for (const auto& row : res) {
        std::cout << row[0].c_str() << " (" << row[1].c_str() << "): "
                  << row[2].c_str() << "\n";
    }
    std::cout << "\n";
}
