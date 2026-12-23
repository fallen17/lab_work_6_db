#pragma once

#include <string>
#include <pqxx/pqxx>

void printOpenCriticalFindings(pqxx::connection& conn);
void findAssetsBySeverity(pqxx::connection& conn, const std::string& severity);
void printDepartmentStats(pqxx::connection& conn);
void printHighRiskDepartments(pqxx::connection& conn);
void printServerSoftwareMap(pqxx::connection& conn);
