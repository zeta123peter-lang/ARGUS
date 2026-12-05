#pragma once
#include "../../core/Finding.h"
#include "../../core/CancellationToken.h"
#include <QList>
#include <QUrl>

class OpenApiAuditEngine final {
public:
    struct Options { int timeoutMs = 6000; qsizetype maxDocumentBytes = 1024 * 1024; };
    // Fetches only the explicitly supplied OpenAPI document URL. No API operation is invoked.
    QList<Finding> audit(const QUrl &documentUrl, const ScopeGuard &scopeGuard,
                         const Options &options, const CancellationTokenPtr &cancel = {}) const;
    QList<Finding> audit(const QUrl &documentUrl, const ScopeGuard &scopeGuard) const
    {
        return audit(documentUrl, scopeGuard, Options{}, CancellationTokenPtr{});
    }
};
