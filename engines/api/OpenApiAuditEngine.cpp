#include "OpenApiAuditEngine.h"
#include <QEventLoop>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <QRegularExpression>
#include <QMap>
#include <QSet>

namespace {
Finding apiFinding(const QString &target,const QString &title,const QString &severity,
                   const QString &state,const QString &evidence,const QString &fix={}) {
    return makeFinding(target,QStringLiteral("API"),title,severity,state,evidence,fix);
}
bool validUrl(const QUrl &u) {
    return u.isValid() && !u.host().isEmpty() && u.userInfo().isEmpty() &&
      (u.scheme()==QStringLiteral("http") || u.scheme()==QStringLiteral("https"));
}
struct SchemaStats { int missingType=0, invalidBounds=0, requiredMissing=0, nestedObjects=0, arraysWithoutItems=0; QStringList samples; };
void inspectSchema(const QJsonObject &schema, const QString &where, int depth, QSet<QString> &visited, SchemaStats &stats) {
    if(depth>12) return;
    const QString ref=schema.value("$ref").toString();
    if(!ref.isEmpty()) { if(visited.contains(ref)) return; visited.insert(ref); return; }
    const QString type=schema.value("type").toString();
    if(type.isEmpty() && !schema.contains("$ref") && !schema.contains("oneOf") && !schema.contains("anyOf") && !schema.contains("allOf") && !schema.contains("not")) {
        ++stats.missingType; if(stats.samples.size()<8) stats.samples<<where;
    }
    const auto numeric=[&](const char *a,const char *b){ if(schema.contains(a)&&schema.contains(b)&&schema.value(a).isDouble()&&schema.value(b).isDouble()&&schema.value(a).toDouble()>schema.value(b).toDouble()){++stats.invalidBounds;if(stats.samples.size()<8)stats.samples<<where+" ("+a+">"+b+")";} };
    numeric("minimum","maximum"); numeric("minLength","maxLength"); numeric("minItems","maxItems");
    const QJsonObject props=schema.value("properties").toObject();
    if(type=="object" || !props.isEmpty()) {
        ++stats.nestedObjects;
        const QJsonArray required=schema.value("required").toArray();
        for(const auto &v:required) if(v.isString()&&!props.contains(v.toString())) {++stats.requiredMissing;if(stats.samples.size()<8)stats.samples<<where+" required:"+v.toString();}
        for(auto it=props.begin();it!=props.end();++it) if(it.value().isObject()) inspectSchema(it.value().toObject(),where+"."+it.key(),depth+1,visited,stats);
    }
    if(type=="array" && !schema.value("items").isObject()) {++stats.arraysWithoutItems;if(stats.samples.size()<8)stats.samples<<where+" (items absent)";}
    if(schema.value("items").isObject()) inspectSchema(schema.value("items").toObject(),where+"[]",depth+1,visited,stats);
    for(const char *comb:{"oneOf","anyOf","allOf"}) for(const auto &v:schema.value(comb).toArray()) if(v.isObject()) inspectSchema(v.toObject(),where+"."+comb,depth+1,visited,stats);
}
}

QList<Finding> OpenApiAuditEngine::audit(const QUrl &input,const ScopeGuard &guard,
                                          const Options &opts,const CancellationTokenPtr &cancel) const {
    QList<Finding> out;
    const QUrl url=input.adjusted(QUrl::NormalizePathSegments);
    const QString target=url.toString(QUrl::RemoveUserInfo|QUrl::StripTrailingSlash);
    if(!validUrl(url)) { out<<apiFinding(target,"URL de spécification invalide","Info","INVALID_TARGET","Une URL HTTP/HTTPS sans identifiants est requise."); return out; }
    if(!guard) { out<<apiFinding(url.host(),"Périmètre absent","High","SCOPE_REQUIRED","Aucun contrôle d'autorisation fourni; aucune requête envoyée."); return out; }
    QString reason;
    if(!guard(&reason)) { out<<apiFinding(url.host(),"Spécification hors périmètre","High","SCOPE_DENIED",reason.isEmpty()?"Autorisation explicite requise.":reason); return out; }
    if(cancel && cancel->isCancelled()) { out<<apiFinding(target,"Analyse API annulée","Info","CANCELLED","Annulée avant requête."); return out; }

    QNetworkAccessManager manager;
    QNetworkRequest req(url);
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy);
    req.setRawHeader("User-Agent","ARGUS-Professional/5.40.0");
    req.setRawHeader("Accept","application/json, application/yaml, */*;q=0.5");
    req.setRawHeader("Connection","close");
    QNetworkReply *reply=manager.get(req);
    QByteArray body; bool tooLarge=false,timedOut=false;
    const qsizetype maxBytes=qBound<qsizetype>(qsizetype(1024),opts.maxDocumentBytes,qsizetype(4*1024*1024));
    QEventLoop loop; QTimer timer; timer.setSingleShot(true); QTimer poll; poll.setInterval(40);
    QObject::connect(reply,&QNetworkReply::readyRead,&loop,[&]{
        const QByteArray chunk=reply->readAll();
        if(body.size()+chunk.size()>maxBytes) { tooLarge=true; reply->abort(); loop.quit(); }
        else body+=chunk;
    });
    QObject::connect(reply,&QNetworkReply::finished,&loop,&QEventLoop::quit);
    QObject::connect(&timer,&QTimer::timeout,&loop,[&]{timedOut=true;reply->abort();loop.quit();});
    QObject::connect(&poll,&QTimer::timeout,&loop,[&]{if(cancel&&cancel->isCancelled()){reply->abort();loop.quit();}});
    timer.start(qBound(250,opts.timeoutMs,30000)); poll.start(); loop.exec(); timer.stop(); poll.stop();
    // Drain any final bytes, still respecting the hard cap.
    const QByteArray tail=reply->readAll();
    if(!tooLarge && body.size()+tail.size()<=maxBytes) body+=tail; else tooLarge=true;

    reason.clear();
    if(!guard(&reason)) { out<<apiFinding(url.host(),"Autorisation retirée","High","SCOPE_REVOKED","Réponse ignorée car le périmètre a changé."); reply->deleteLater(); return out; }
    if(cancel&&cancel->isCancelled()) { out<<apiFinding(target,"Analyse API annulée","Info","CANCELLED","Résultats ignorés après annulation."); reply->deleteLater(); return out; }
    if(tooLarge) { out<<apiFinding(target,"Spécification trop volumineuse","Medium","DOCUMENT_SIZE_LIMIT",QString("La limite de %1 octets a été dépassée.").arg(maxBytes),"Publier une spécification OpenAPI maîtrisée et limitée."); reply->deleteLater(); return out; }
    const int status=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray serverHeader=reply->rawHeader("Server").toLower();
    const bool cdnObserved=reply->hasRawHeader("CF-Ray") || reply->hasRawHeader("CF-Cache-Status") ||
        reply->hasRawHeader("X-Cache") || reply->hasRawHeader("Via") || serverHeader.contains("cloudflare") ||
        serverHeader.contains("akamai") || serverHeader.contains("fastly");
    if(cdnObserved) out<<apiFinding(target,"Intermédiaire CDN/WAF détecté","Info","CDN_WAF_OBSERVED",
        QString("Un intermédiaire CDN/proxy est suggéré par les en-têtes HTTP (Server: %1). Le résultat décrit uniquement la surface visible depuis le point de scan.").arg(QString::fromLatin1(reply->rawHeader("Server"))),
        "Pour un audit complet autorisé, fournir au propriétaire une fenêtre de test et faire autoriser l'IP du scanner; analyser séparément l'origine dans un environnement contrôlé.");
    if((status==403 || status==429 || status==503) && cdnObserved) {
        out<<apiFinding(target,"Analyse limitée par le CDN/WAF","Medium","CDN_WAF_SCAN_LIMITED",
            QString("Le point d'accès a répondu HTTP %1 derrière un intermédiaire CDN/proxy. ARGUS n'essaie pas de contourner ce contrôle; le contenu OpenAPI n'a pas été audité.").arg(status),
            "Demander au propriétaire une autorisation explicite, une règle temporaire d'allowlist pour l'IP du scanner ou un endpoint de préproduction; relancer ensuite le scan dans le périmètre approuvé.");
        reply->deleteLater(); return out;
    }
    if(timedOut || status==0 || reply->error()!=QNetworkReply::NoError) {
        out<<apiFinding(target,"Téléchargement de spécification impossible","Info","FETCH_ERROR",timedOut?"Délai maximal dépassé.":reply->errorString()); reply->deleteLater(); return out;
    }
    if(reply->attribute(QNetworkRequest::RedirectionTargetAttribute).isValid()) {
        out<<apiFinding(target,"Redirection non suivie","Info","REDIRECT_NOT_FOLLOWED","Le document redirige vers "+reply->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl().toString(),"Vérifier la destination et l'autoriser explicitement avant de relancer."); reply->deleteLater(); return out;
    }
    if(status<200 || status>=300) { out<<apiFinding(target,"Statut HTTP inattendu","Info","HTTP_STATUS",QString("Statut HTTP %1.").arg(status)); reply->deleteLater(); return out; }
    QJsonParseError parseError; const QJsonDocument doc=QJsonDocument::fromJson(body,&parseError);
    if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) {
        out<<apiFinding(target,"Document OpenAPI non reconnu","Medium","INVALID_OPENAPI_JSON",QString("JSON invalide ou racine non objet : %1").arg(parseError.errorString()),"Fournir une spécification OpenAPI JSON valide. Les documents YAML ne sont pas encore pris en charge."); reply->deleteLater(); return out;
    }
    const QJsonObject root=doc.object();
    const QString version=root.value("openapi").toString();
    const QString swagger=root.value("swagger").toString();
    if(!version.startsWith("3.") && swagger!="2.0") {
        out<<apiFinding(target,"Version OpenAPI non reconnue","Medium","OPENAPI_VERSION_MISSING","Le champ openapi 3.x ou swagger 2.0 est absent."); reply->deleteLater(); return out;
    }
    out<<apiFinding(target,"Spécification API reconnue","Info","OPENAPI_VALID",QString("Format %1; titre : %2; version API : %3; taille : %4 octets.").arg(version.isEmpty()?swagger:version,root.value("info").toObject().value("title").toString("sans titre"),root.value("info").toObject().value("version").toString("non précisée")).arg(body.size()));
    const QJsonObject paths=root.value("paths").toObject();
    int operations=0,withoutOperationId=0,withoutSummary=0;
    int operationsWithoutSecurity=0,writeOperations=0,externalReferences=0;
    int missingPathParameters=0,invalidPathParameterRequired=0,parametersWithoutSchema=0;
    int optionalRequestBodies=0,sensitiveRoutes=0;
    QStringList unauthenticatedDocumentedRoutes,writeRouteSamples;
    QStringList missingPathParameterSamples,weakParameterSamples,optionalBodySamples,sensitiveRouteSamples;
    const QJsonArray rootSecurity=root.value("security").toArray();
    const QStringList methods={"get","post","put","patch","delete","options","head","trace"};
    for(auto it=paths.begin();it!=paths.end();++it) {
        if(!it.value().isObject()) continue;
        const QString route=it.key();
        const QJsonObject pathItem=it.value().toObject();
        if(pathItem.value("$ref").isString() && pathItem.value("$ref").toString().startsWith("http")) ++externalReferences;
        for(const QString &method:methods) {
            const QJsonValue value=pathItem.value(method); if(!value.isObject()) continue;
            ++operations; const QJsonObject op=value.toObject();
            if(op.value("operationId").toString().trimmed().isEmpty()) ++withoutOperationId;
            if(op.value("summary").toString().trimmed().isEmpty()) ++withoutSummary;
            // Operation-level security overrides root-level security, including an explicit empty array.
            const QJsonArray effectiveSecurity=op.contains("security") ? op.value("security").toArray() : rootSecurity;
            if(effectiveSecurity.isEmpty()) {
                ++operationsWithoutSecurity;
                if(unauthenticatedDocumentedRoutes.size()<8) unauthenticatedDocumentedRoutes<<method.toUpper()+" "+route;
            }
            if(method=="put" || method=="patch" || method=="delete") {
                ++writeOperations;
                if(writeRouteSamples.size()<8) writeRouteSamples<<method.toUpper()+" "+route;
            }
            // Merge path-level and operation-level parameter declarations by (name,in).
            // Operation-level declarations override path-level declarations per OpenAPI.
            QMap<QString,QJsonObject> declaredParameters;
            const auto collectParameters=[&](const QJsonArray &array) {
                for(const QJsonValue &parameter:array) {
                    if(!parameter.isObject()) continue;
                    const QJsonObject param=parameter.toObject();
                    const QString ref=param.value("$ref").toString();
                    if(ref.startsWith("http")) ++externalReferences;
                    const QString key=param.value("in").toString()+"|"+param.value("name").toString();
                    if(!key.startsWith("|") && !key.endsWith("|")) declaredParameters.insert(key,param);
                }
            };
            collectParameters(pathItem.value("parameters").toArray());
            collectParameters(op.value("parameters").toArray());
            const QRegularExpression pathToken(QStringLiteral("\\{([^{}]+)\\}"));
            auto tokenIt=pathToken.globalMatch(route);
            while(tokenIt.hasNext()) {
                const QString name=tokenIt.next().captured(1);
                const QString key=QStringLiteral("path|")+name;
                if(!declaredParameters.contains(key)) {
                    ++missingPathParameters;
                    if(missingPathParameterSamples.size()<8) missingPathParameterSamples<<method.toUpper()+" "+route+" ("+name+")";
                } else if(!declaredParameters.value(key).value("required").toBool(false)) {
                    ++invalidPathParameterRequired;
                }
            }
            for(auto paramIt=declaredParameters.cbegin();paramIt!=declaredParameters.cend();++paramIt) {
                const QJsonObject param=paramIt.value();
                if(param.contains("$ref")) continue; // Referenced parameter cannot be assessed without resolving $ref.
                const bool hasSchema=param.value("schema").isObject() || param.value("content").isObject();
                if(!hasSchema) {
                    ++parametersWithoutSchema;
                    if(weakParameterSamples.size()<8) weakParameterSamples<<method.toUpper()+" "+route+" : "+param.value("name").toString();
                }
            }
            if(op.value("requestBody").isObject()) {
                const QJsonObject requestBody=op.value("requestBody").toObject();
                if(!requestBody.contains("$ref") && !requestBody.value("required").toBool(false)) {
                    ++optionalRequestBodies;
                    if(optionalBodySamples.size()<8) optionalBodySamples<<method.toUpper()+" "+route;
                }
                if(requestBody.value("$ref").toString().startsWith("http")) ++externalReferences;
            }
            if(route.contains(QRegularExpression(QStringLiteral("(admin|user|account|role|permission|payment|billing|tenant|token)"),QRegularExpression::CaseInsensitiveOption))) {
                ++sensitiveRoutes;
                if(sensitiveRouteSamples.size()<8) sensitiveRouteSamples<<method.toUpper()+" "+route;
            }
        }
    }
    out<<apiFinding(target,"Inventaire des opérations API","Info","API_INVENTORY",QString("%1 chemins; %2 opérations HTTP déclarées.").arg(paths.size()).arg(operations));
    if(operations==0) out<<apiFinding(target,"Aucune opération déclarée","Medium","NO_API_OPERATIONS","L'objet paths ne contient aucune opération HTTP reconnue.");
    if(withoutOperationId) out<<apiFinding(target,"Identifiants d'opération manquants","Low","OPERATION_ID_MISSING",QString("%1 opération(s) sans operationId.").arg(withoutOperationId),"Ajouter des operationId uniques pour faciliter génération de clients, traçabilité et gouvernance.");
    if(withoutSummary) out<<apiFinding(target,"Descriptions d'opération incomplètes","Low","OPERATION_SUMMARY_MISSING",QString("%1 opération(s) sans summary.").arg(withoutSummary),"Documenter les opérations pour faciliter revue et maintenance.");
    if(operationsWithoutSecurity) out<<apiFinding(target,"Opérations sans sécurité déclarée","Medium","API_OPERATION_NO_SECURITY",QString("%1 opération(s) n'héritent d'aucune exigence de sécurité dans la spécification. Exemples : %2. Ceci décrit le contrat OpenAPI et ne prouve pas un accès anonyme effectif.").arg(operationsWithoutSecurity).arg(unauthenticatedDocumentedRoutes.join(", ")),"Déclarer les exigences de sécurité applicables au niveau global ou opérationnel, puis vérifier leur application côté serveur.");
    if(writeOperations) out<<apiFinding(target,"Opérations de modification déclarées","Info","API_WRITE_METHODS_DECLARED",QString("%1 opération(s) PUT/PATCH/DELETE déclarées. Exemples : %2. Aucun endpoint n'a été appelé.").arg(writeOperations).arg(writeRouteSamples.join(", ")),"Vérifier l'autorisation par ressource, la protection CSRF lorsque pertinente, la journalisation et les contrôles métier.");
    if(externalReferences) out<<apiFinding(target,"Références externes dans la spécification","Low","API_EXTERNAL_REFERENCES",QString("%1 référence(s) externes détectée(s); ARGUS ne les résout pas automatiquement.").arg(externalReferences),"Examiner les références et n'autoriser leur résolution qu'après validation de leur origine.");
    if(missingPathParameters) out<<apiFinding(target,"Paramètres de chemin non déclarés","Medium","API_PATH_PARAMETER_UNDECLARED",QString("%1 paramètre(s) entre accolades dans les chemins ne possèdent pas de déclaration correspondante. Exemples : %2.").arg(missingPathParameters).arg(missingPathParameterSamples.join(", ")),"Déclarer chaque paramètre de chemin avec in=path, un schéma et required=true.");
    if(invalidPathParameterRequired) out<<apiFinding(target,"Paramètres de chemin non obligatoires","Medium","API_PATH_PARAMETER_NOT_REQUIRED",QString("%1 déclaration(s) de paramètres in=path n'indiquent pas required=true.").arg(invalidPathParameterRequired),"Dans OpenAPI, tout paramètre de chemin doit être obligatoire.");
    if(parametersWithoutSchema) out<<apiFinding(target,"Paramètres sans schéma documenté","Low","API_PARAMETER_SCHEMA_MISSING",QString("%1 paramètre(s) n'ont ni schema ni content. Exemples : %2.").arg(parametersWithoutSchema).arg(weakParameterSamples.join(", ")),"Documenter le type, le format et les contraintes des paramètres.");
    if(optionalRequestBodies) out<<apiFinding(target,"Corps de requête non obligatoires","Info","API_REQUEST_BODY_OPTIONAL",QString("%1 opération(s) avec requestBody déclarent required=false ou omettent ce champ. Exemples : %2.").arg(optionalRequestBodies).arg(optionalBodySamples.join(", ")),"Vérifier si le corps doit être facultatif selon le contrat métier.");
    if(sensitiveRoutes) out<<apiFinding(target,"Routes potentiellement sensibles à examiner","Info","API_SENSITIVE_ROUTE_INVENTORY",QString("%1 route(s) correspondent à des motifs de nommage sensibles. Exemples : %2. Ce classement lexical n'est pas une preuve de vulnérabilité.").arg(sensitiveRoutes).arg(sensitiveRouteSamples.join(", ")),"Examiner les contrôles d'autorisation par objet, fonction et tenant sur ces routes.");
    SchemaStats schemaStats; QSet<QString> visitedSchemaRefs;
    const QJsonObject schemaComponents=root.value("components").toObject().value("schemas").toObject();
    for(auto it=schemaComponents.begin();it!=schemaComponents.end();++it) if(it.value().isObject())
        inspectSchema(it.value().toObject(),"components.schemas."+it.key(),0,visitedSchemaRefs,schemaStats);
    for(auto it=paths.begin();it!=paths.end();++it) if(it.value().isObject()) {
        const QJsonObject pathItem=it.value().toObject();
        for(const QString &method:methods) if(pathItem.value(method).isObject()) {
            const QJsonObject op=pathItem.value(method).toObject();
            for(const auto &paramValue:op.value("parameters").toArray()) if(paramValue.isObject() && paramValue.toObject().value("schema").isObject())
                inspectSchema(paramValue.toObject().value("schema").toObject(),method.toUpper()+" "+it.key()+" parameter "+paramValue.toObject().value("name").toString(),0,visitedSchemaRefs,schemaStats);
            const QJsonObject bodyObject=op.value("requestBody").toObject();
            const QJsonObject content=bodyObject.value("content").toObject();
            for(auto media=content.begin();media!=content.end();++media) if(media.value().isObject() && media.value().toObject().value("schema").isObject())
                inspectSchema(media.value().toObject().value("schema").toObject(),method.toUpper()+" "+it.key()+" body "+media.key(),0,visitedSchemaRefs,schemaStats);
        }
    }
    if(schemaStats.missingType) out<<apiFinding(target,"Schémas sans type explicite","Low","API_SCHEMA_TYPE_MISSING",QString("%1 schéma(s) sans type explicite ni composition reconnue. Exemples : %2. Contrôle de qualité contractuelle, pas une preuve de vulnérabilité.").arg(schemaStats.missingType).arg(schemaStats.samples.join(", ")),"Préciser type ou composition oneOf/anyOf/allOf lorsque cela correspond au contrat.");
    if(schemaStats.invalidBounds) out<<apiFinding(target,"Contraintes de schéma incohérentes","Medium","API_SCHEMA_INVALID_BOUNDS",QString("%1 contrainte(s) min supérieure(s) à max. Exemples : %2.").arg(schemaStats.invalidBounds).arg(schemaStats.samples.join(", ")),"Corriger les bornes numériques, de longueur ou de cardinalité.");
    if(schemaStats.requiredMissing) out<<apiFinding(target,"Propriétés requises non définies","Medium","API_SCHEMA_REQUIRED_PROPERTY_MISSING",QString("%1 propriété(s) listée(s) dans required mais absente(s) de properties. Exemples : %2.").arg(schemaStats.requiredMissing).arg(schemaStats.samples.join(", ")),"Aligner required et properties dans le schéma.");
    if(schemaStats.arraysWithoutItems) out<<apiFinding(target,"Schémas de tableaux sans items","Low","API_SCHEMA_ARRAY_ITEMS_MISSING",QString("%1 tableau(x) sans schéma items. Exemples : %2.").arg(schemaStats.arraysWithoutItems).arg(schemaStats.samples.join(", ")),"Déclarer le schéma des éléments du tableau.");
    if(schemaStats.nestedObjects) out<<apiFinding(target,"Schémas objets imbriqués inspectés","Info","API_SCHEMA_NESTED_OBJECTS",QString("%1 schéma(s) objet(s) inspecté(s), avec récursion bornée à 12 niveaux. Les références $ref ne sont pas résolues dans cette version.").arg(schemaStats.nestedObjects));
    const QJsonObject components=root.value("components").toObject();
    const QJsonObject securitySchemes=components.value("securitySchemes").toObject();
    const QJsonObject legacySecurity=root.value("securityDefinitions").toObject();
    if(securitySchemes.isEmpty() && legacySecurity.isEmpty()) out<<apiFinding(target,"Schéma de sécurité non déclaré","Medium","SECURITY_SCHEME_UNDECLARED","Aucun security scheme n'est déclaré dans components.securitySchemes ou securityDefinitions.","Décrire les mécanismes d'authentification attendus et les exigences de sécurité. Cette absence documentaire ne prouve pas une API accessible sans authentification.");

    // Check that every security requirement references a declared scheme.
    // This is a contract-consistency check, not a live authentication test.
    int unresolvedSecuritySchemes = 0;
    QStringList unresolvedSecuritySamples;
    const auto inspectSecurityRequirements = [&](const QJsonArray &requirements, const QString &where) {
        for (const QJsonValue &requirementValue : requirements) {
            if (!requirementValue.isObject()) continue;
            const QJsonObject requirement = requirementValue.toObject();
            for (auto it = requirement.begin(); it != requirement.end(); ++it) {
                const bool declared = securitySchemes.contains(it.key()) || legacySecurity.contains(it.key());
                if (!declared) {
                    ++unresolvedSecuritySchemes;
                    if (unresolvedSecuritySamples.size() < 8)
                        unresolvedSecuritySamples << where + ":" + it.key();
                }
            }
        }
    };
    inspectSecurityRequirements(root.value("security").toArray(), QStringLiteral("global"));
    for (auto pathIt = paths.begin(); pathIt != paths.end(); ++pathIt) {
        if (!pathIt.value().isObject()) continue;
        const QJsonObject pathItem = pathIt.value().toObject();
        for (const QString &method : methods) {
            if (!pathItem.value(method).isObject()) continue;
            const QJsonObject operation = pathItem.value(method).toObject();
            if (operation.contains("security"))
                inspectSecurityRequirements(operation.value("security").toArray(), method.toUpper() + " " + pathIt.key());
        }
    }
    if (unresolvedSecuritySchemes)
        out << apiFinding(target, "Références de sécurité OpenAPI non résolues", "Medium",
            "API_SECURITY_SCHEME_UNRESOLVED",
            QString("%1 référence(s) de mécanisme de sécurité ne correspondent à aucune définition. Exemples : %2.")
                .arg(unresolvedSecuritySchemes).arg(unresolvedSecuritySamples.join(", ")),
            "Déclarer chaque mécanisme référencé dans components.securitySchemes (OpenAPI 3) ou securityDefinitions (Swagger 2).");
    if(root.value("servers").toArray().isEmpty() && swagger!="2.0") out<<apiFinding(target,"Serveurs API non documentés","Low","SERVERS_UNDECLARED","Aucune URL servers n'est déclarée.","Documenter les environnements et bases URL sans y inclure de secrets.");
    reply->deleteLater(); return out;
}
