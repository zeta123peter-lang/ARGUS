#include "../database/FindingRepository.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <iostream>
int main(int argc,char **argv){QCoreApplication app(argc,argv);QTemporaryDir dir;if(!dir.isValid())return 1;FindingRepository repo(dir.filePath("test.sqlite3"));QString error;if(!repo.open(&error)){std::cerr<<error.toStdString()<<"\n";return 2;}const Finding f=makeFinding("127.0.0.1","TEST","SQLite roundtrip","Info","OK","local fixture");if(!repo.save(f,&error)){std::cerr<<error.toStdString()<<"\n";return 3;}const auto rows=repo.latest(10,&error);if(rows.size()!=1||rows.first().title!="SQLite roundtrip")return 4;std::cout<<"SQLite repository integration passed\n";return 0;}
