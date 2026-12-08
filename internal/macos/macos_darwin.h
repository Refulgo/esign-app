// Declarations of macos_darwin.m, for the package's Go files.
char *rds_default_pdf_app(void);
int rds_set_default_pdf_app(const char *bundleID);
int rds_share(const char *path, double x, double y, double w, double h);
int rds_email(const char *path);
void rds_register_services(void);
int rds_sketch_menu(double x, double y, double w, double h);
int rds_exclude_from_backup(const char *path);
