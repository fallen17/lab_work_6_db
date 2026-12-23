#include "injections.h"

#include <iostream>

void demoInjection1Tautology(pqxx::connection& conn, const std::string& input) {
    std::cout << "Инъекция 1: тавтология OR '1'='1'\n";
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT a.hostname, v.cve_id, v.severity "
            "FROM findings f "
            "JOIN assets a ON f.asset_id = a.id "
            "JOIN vulnerabilities v ON f.vulnerability_id = v.id "
            "WHERE v.severity = '" + input + "';";
        pqxx::result res = txn.exec(sql);
        std::cout << "[Уязвимый] строк: " << res.size() << "\n";
    }
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT a.hostname, v.cve_id, v.severity "
            "FROM findings f "
            "JOIN assets a ON f.asset_id = a.id "
            "JOIN vulnerabilities v ON f.vulnerability_id = v.id "
            "WHERE v.severity = $1;";
        pqxx::result res = txn.exec_params(sql, input);
        std::cout << "[Защищённый] строк: " << res.size() << "\n\n";
    }
}

void demoInjection2Comment(pqxx::connection& conn, const std::string& input) {
    std::cout << "Инъекция 2: обход AND f.status = 'open' через комментарий\n";
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT a.hostname, v.cve_id, f.status "
            "FROM findings f "
            "JOIN assets a ON f.asset_id = a.id "
            "JOIN vulnerabilities v ON f.vulnerability_id = v.id "
            "WHERE a.hostname = '" + input + "' AND f.status = 'open';";
        pqxx::result res = txn.exec(sql);
        std::cout << "[Уязвимый] строк: " << res.size() << "\n";
        for (const auto& row : res) {
            std::cout << "  " << row[0].c_str() << " | " << row[1].c_str()
                      << " | status=" << row[2].c_str() << "\n";
        }
    }
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT a.hostname, v.cve_id, f.status "
            "FROM findings f "
            "JOIN assets a ON f.asset_id = a.id "
            "JOIN vulnerabilities v ON f.vulnerability_id = v.id "
            "WHERE a.hostname = $1 AND f.status = 'open';";
        pqxx::result res = txn.exec_params(sql, input);
        std::cout << "[Защищённый] строк: " << res.size() << "\n\n";
    }
}

void demoInjection3UnionDepartments(pqxx::connection& conn, const std::string& input) {
    std::cout << "Инъекция 3: UNION SELECT из departments\n";
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT hostname, status FROM assets WHERE hostname = '" + input + "';";
        pqxx::result res = txn.exec(sql);
        std::cout << "[Уязвимый] строк: " << res.size() << "\n";
        for (const auto& row : res) {
            std::cout << "  " << row[0].c_str() << " | " << row[1].c_str() << "\n";
        }
    }
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT hostname, status FROM assets WHERE hostname = $1;";
        pqxx::result res = txn.exec_params(sql, input);
        std::cout << "[Защищённый] строк: " << res.size() << "\n\n";
    }
}

void demoInjection4SchemaRecon(pqxx::connection& conn, const std::string& input) {
    std::cout << "Инъекция 4: разведка таблиц через information_schema\n";
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT name, version FROM software WHERE name = '" + input + "';";
        pqxx::result res = txn.exec(sql);
        std::cout << "[Уязвимый] строк: " << res.size() << "\n";
        for (const auto& row : res) {
            std::cout << "  " << row[0].c_str() << " | " << row[1].c_str() << "\n";
        }
    }
    {
        pqxx::read_transaction txn(conn);
        std::string sql =
            "SELECT name, version FROM software WHERE name = $1;";
        pqxx::result res = txn.exec_params(sql, input);
        std::cout << "[Защищённый] строк: " << res.size() << "\n\n";
    }
}

void demoInjection5StackedUpdate(pqxx::connection& conn, const std::string& input) {
    std::cout << "Инъекция 5: stacked-инъекция UPDATE (с ROLLBACK)\n";
    {
        pqxx::work txn(conn);
        std::string sql =
            "SELECT id, hostname FROM assets WHERE hostname = '" + input + "';";
        txn.exec(sql);
        pqxx::result check = txn.exec("SELECT COUNT(*) FROM findings WHERE status = 'open';");
        std::cout << "[Уязвимый] открытых уязвимостей после UPDATE: "
                  << check[0][0].c_str() << "\n";
        txn.abort();
        std::cout << "[ROLLBACK] изменения отменены.\n";
    }
    {
        pqxx::work txn(conn);
        std::string sql = "SELECT id, hostname FROM assets WHERE hostname = $1;";
        pqxx::result res = txn.exec_params(sql, input);
        std::cout << "[Защищённый] строк: " << res.size() << " (UPDATE не выполнился)\n\n";
    }
}
