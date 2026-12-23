#pragma once

#include <string>
#include <pqxx/pqxx>

void demoInjection1Tautology(pqxx::connection& conn, const std::string& input);
void demoInjection2Comment(pqxx::connection& conn, const std::string& input);
void demoInjection3UnionDepartments(pqxx::connection& conn, const std::string& input);
void demoInjection4SchemaRecon(pqxx::connection& conn, const std::string& input);
void demoInjection5StackedUpdate(pqxx::connection& conn, const std::string& input);
