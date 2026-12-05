#include "../../database/EventRepository.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <iostream>
int main(int argc,char **argv){QCoreApplication app(argc,argv);QTemporaryDir dir;if(!dir.isValid())return 1;EventRepository repo(dir.filePath("events.sqlite3"));QString error;if(!repo.initialize(&error)){std::cerr<<error.toStdString();return 2;}AuditEvent e;e.eventKey="task_finished:abc";e.eventType="TASK_FINISHED";e.severity="ERROR";e.projectId="project-a";e.taskId="abc";e.target="127.0.0.1";e.title="Audit échoué";e.message="Test événement";if(!repo.appendOnce(e,&error)||!repo.appendOnce(e,&error)){std::cerr<<error.toStdString();return 3;}auto all=repo.list(QString(),QString(),{},10,&error);if(!error.isEmpty()||all.size()!=1||all.first().taskId!="abc")return 4;auto filtered=repo.list("ERROR","project-a",{},10,&error);if(!error.isEmpty()||filtered.size()!=1)return 5;auto empty=repo.list("INFO",QString(),{},10,&error);if(!error.isEmpty()||!empty.isEmpty())return 6;std::cout<<"event repository integration: OK\n";return 0;}
