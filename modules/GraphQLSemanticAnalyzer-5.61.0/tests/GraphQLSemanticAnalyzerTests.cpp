#include "argus/api/GraphQLSemanticAnalyzer.h"
#include <QtTest>
using namespace argus::api;
class GraphQLSemanticAnalyzerTests : public QObject {
    Q_OBJECT
private slots:
    void detectsUndefinedFragment() {
        auto r = GraphQLSemanticAnalyzer{}.analyze("query { user { ...Missing } }");
        QVERIFY(!r.valid);
        QVERIFY(std::any_of(r.diagnostics.begin(), r.diagnostics.end(), [](const auto &d){ return d.code == "GQL_FRAGMENT_UNDEFINED"; }));
    }
    void detectsFragmentCycle() {
        auto r = GraphQLSemanticAnalyzer{}.analyze("query { ...A } fragment A on User { ...B } fragment B on User { ...A }");
        QVERIFY(!r.valid);
        QVERIFY(std::any_of(r.diagnostics.begin(), r.diagnostics.end(), [](const auto &d){ return d.code == "GQL_FRAGMENT_CYCLE"; }));
    }
    void detectsUndefinedVariable() {
        auto r = GraphQLSemanticAnalyzer{}.analyze("query Q { user(id: $missing) { id } }");
        QVERIFY(!r.valid);
        QVERIFY(std::any_of(r.diagnostics.begin(), r.diagnostics.end(), [](const auto &d){ return d.code == "GQL_VARIABLE_UNDEFINED"; }));
    }
    void reportsConditionalDirective() {
        auto r = GraphQLSemanticAnalyzer{}.analyze("query Q($hide: Boolean!) { user { email @skip(if: $hide) } }");
        QVERIFY(std::any_of(r.diagnostics.begin(), r.diagnostics.end(), [](const auto &d){ return d.code == "GQL_CONDITIONAL_DIRECTIVE_PRESENT"; }));
    }
};
QTEST_GUILESS_MAIN(GraphQLSemanticAnalyzerTests)
#include "GraphQLSemanticAnalyzerTests.moc"
