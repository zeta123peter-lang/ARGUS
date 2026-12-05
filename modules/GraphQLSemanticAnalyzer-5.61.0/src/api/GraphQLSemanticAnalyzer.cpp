#include "argus/api/GraphQLSemanticAnalyzer.h"
#include <QRegularExpression>
#include <QSet>

namespace argus::api {
GraphQLSemanticResult GraphQLSemanticAnalyzer::analyze(const QString &document) const {
    GraphQLSemanticResult out;
    const auto add = [&](const QString &code, const QString &severity, const QString &message) {
        out.diagnostics.push_back({code, severity, message});
        if (severity == "ERROR") out.valid = false;
    };
    if (document.size() > 1024 * 1024) {
        add("GQL_DOCUMENT_TOO_LARGE", "ERROR", "Document exceeds the 1 MiB analysis limit.");
        return out;
    }
    const QRegularExpression fragmentRe(R"(\bfragment\s+([_A-Za-z][_0-9A-Za-z]*)\s+on\s+[_A-Za-z][_0-9A-Za-z]*)");
    const QRegularExpression spreadRe(R"(\.\.\.\s*([_A-Za-z][_0-9A-Za-z]*))");
    const QRegularExpression variableDefRe(R"(\(\s*\$([_A-Za-z][_0-9A-Za-z]*)\s*:\s*[^,)]+)");
    const QRegularExpression variableUseRe(R"(\$([_A-Za-z][_0-9A-Za-z]*))");
    const QRegularExpression operationRe(R"(\b(query|mutation|subscription)\b[^\{]*\{)");

    QMap<QString, QString> fragments;
    auto fit = fragmentRe.globalMatch(document);
    while (fit.hasNext()) {
        const auto m = fit.next();
        const QString name = m.captured(1);
        if (fragments.contains(name)) add("GQL_FRAGMENT_DUPLICATE", "ERROR", "Duplicate fragment definition: " + name);
        fragments.insert(name, name);
        ++out.fragmentCount;
    }
    QSet<QString> spreads;
    auto sit = spreadRe.globalMatch(document);
    while (sit.hasNext()) {
        const QString name = sit.next().captured(1);
        if (name != "on") spreads.insert(name);
    }
    for (const QString &name : spreads) {
        if (!fragments.contains(name)) add("GQL_FRAGMENT_UNDEFINED", "ERROR", "Fragment spread has no matching definition: " + name);
    }

    // Build a conservative fragment dependency graph and detect cycles.
    QMap<QString, QSet<QString>> graph;
    for (auto it = fragments.cbegin(); it != fragments.cend(); ++it) {
        const int start = document.indexOf(QRegularExpression("\\bfragment\\s+" + QRegularExpression::escape(it.key()) + "\\b"));
        if (start < 0) continue;
        int end = document.indexOf(QRegularExpression("\\bfragment\\s+[_A-Za-z]"), start + 8);
        if (end < 0) end = document.size();
        const QString body = document.mid(start, end - start);
        auto deps = spreadRe.globalMatch(body);
        while (deps.hasNext()) {
            const QString dep = deps.next().captured(1);
            if (fragments.contains(dep)) graph[it.key()].insert(dep);
        }
    }
    QSet<QString> visiting, visited;
    std::function<void(const QString&)> dfs = [&](const QString &node) {
        if (visiting.contains(node)) { add("GQL_FRAGMENT_CYCLE", "ERROR", "Fragment cycle detected involving: " + node); return; }
        if (visited.contains(node)) return;
        visiting.insert(node);
        for (const QString &next : graph.value(node)) dfs(next);
        visiting.remove(node); visited.insert(node);
    };
    for (const QString &name : fragments.keys()) dfs(name);

    QSet<QString> defined, used;
    auto dit = variableDefRe.globalMatch(document);
    while (dit.hasNext()) { defined.insert(dit.next().captured(1)); }
    auto uit = variableUseRe.globalMatch(document);
    while (uit.hasNext()) { used.insert(uit.next().captured(1)); }
    out.variableCount = defined.size();
    for (const QString &v : used) if (!defined.contains(v))
        add("GQL_VARIABLE_UNDEFINED", "ERROR", "Variable is used but no definition was detected: $" + v);
    for (const QString &v : defined) if (!used.contains(v))
        add("GQL_VARIABLE_UNUSED", "INFO", "Variable appears unused: $" + v);

    if (document.contains("@skip") || document.contains("@include"))
        add("GQL_CONDITIONAL_DIRECTIVE_PRESENT", "INFO", "Conditional directives are present; runtime variable values affect selected fields.");
    static const QRegularExpression unknownDirectiveRe(R"(@([_A-Za-z][_0-9A-Za-z]*))");
    QSet<QString> known{"skip", "include", "deprecated", "specifiedBy", "defer", "stream"};
    auto dit2 = unknownDirectiveRe.globalMatch(document);
    while (dit2.hasNext()) {
        const QString name = dit2.next().captured(1);
        if (!known.contains(name)) add("GQL_CUSTOM_DIRECTIVE_REVIEW", "INFO", "Custom directive requires schema-aware review: @" + name);
    }
    if (!operationRe.match(document).hasMatch() && !document.trimmed().startsWith('{'))
        add("GQL_OPERATION_NOT_RECOGNIZED", "WARNING", "No conventional operation definition was recognized.");
    return out;
}
}
