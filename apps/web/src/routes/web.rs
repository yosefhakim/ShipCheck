use laravel::prelude::*;
use crate::http::handlers::scan;

pub fn routes(route: &mut Router) {
    route.inertia("/", "Welcome");
    route.get("/api/scan-repo", scan::scan_repo);
    route.get("/api/scan-code", scan::scan_code);
    route.get("/api/scans", scan::list_scans);
    route.get("/badge", scan::badge);
}
