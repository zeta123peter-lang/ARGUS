#pragma once
#include <QString>
#include <QStringList>
#include <QVector>
#include <QMap>

namespace argus::api {
struct GraphQLDiagnostic {
    QString code;
    QString severity;
    QString message;
};
struct GraphQLSemanticResult {
    bool valid = true;
    int fragmentCount = 0;
    int variableCount = 0;
    QStringList expandedFields;
    QVector<GraphQLDiagnostic> diagnostics;
};
class GraphQLSemanticAnalyzer {
public:
    // Lightweight semantic checks over a document. Not a complete GraphQL spec implementation.
    GraphQLSemanticResult analyze(const QString &document) const;
};
}
