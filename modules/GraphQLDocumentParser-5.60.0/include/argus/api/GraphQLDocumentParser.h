#pragma once
#include <QString>
#include <QStringList>
#include <QVector>
#include <QMap>
#include <optional>

namespace argus::api {
struct GraphQLField {
    QString name;
    QString alias;
    int depth = 0;
    int line = 1;
    QStringList arguments;
};
struct GraphQLAnalysis {
    bool valid = false;
    QString error;
    int maxDepth = 0;
    int fieldCount = 0;
    int operationCount = 0;
    QStringList fragmentsUsed;
    QVector<GraphQLField> fields;
};
class GraphQLDocumentParser {
public:
    // Bounded structural parser for GraphQL documents. It does not execute queries.
    static GraphQLAnalysis analyze(const QString &document, int maxTokens = 20000,
                                   int maxNesting = 128);
};
}
