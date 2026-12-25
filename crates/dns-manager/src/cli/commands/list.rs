//! `dns-manager list`.

use std::fmt::Write as _;
use std::process::ExitCode;

use dns_manager_core::paths::Paths;

use crate::api::{self, RouteList};
use crate::cli::args::ListArgs;
use crate::cli::{client, output, routes};

pub fn run(args: &ListArgs, paths: &Paths) -> ExitCode {
    output::reply(args.json, client::get(paths, &path(args)), describe)
}

fn path(args: &ListArgs) -> String {
    let params = [
        ("zone", &args.zone),
        ("state", &args.state),
        ("owner", &args.owner),
    ];
    let query: Vec<_> = params
        .into_iter()
        .filter_map(|(name, value)| Some(format!("{name}={}", api::encode(value.as_ref()?))))
        .collect();
    if query.is_empty() {
        api::ROUTES.to_owned()
    } else {
        format!("{}?{}", api::ROUTES, query.join("&"))
    }
}

fn describe(list: &RouteList) -> String {
    if list.routes.is_empty() {
        return "No Routes.".to_owned();
    }
    let mut rows = vec![["HOSTNAME", "UPSTREAM", "OWNER", "STATE", "APPLIED"].map(String::from)];
    rows.extend(list.routes.iter().map(|route| {
        [
            route.hostname.to_string(),
            routes::url(&route.route.upstream),
            routes::owner(route),
            routes::state(route.state).to_owned(),
            if route.applied { "yes" } else { "no" }.to_owned(),
        ]
    }));
    let widths: [usize; 5] = std::array::from_fn(|column| {
        let lengths = rows.iter().map(|row| row[column].chars().count());
        lengths.max().unwrap_or_default()
    });
    let mut text = String::new();
    for row in rows {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(widths) {
            let _ = write!(line, "{cell:<width$}  ");
        }
        let _ = writeln!(text, "{}", line.trim_end());
    }
    text.truncate(text.trim_end().len());
    text
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::cli::routes::tests::report;

    #[test]
    fn routes_are_listed_as_a_table() {
        let list = json!({ "routes": [
            report("a.test", "localhost"),
            report("api.a.test", "127.0.0.1"),
        ] });
        let list: RouteList = serde_json::from_value(list).unwrap();
        assert_eq!(
            describe(&list),
            "HOSTNAME    UPSTREAM               OWNER     STATE    APPLIED\n\
             a.test      http://localhost:3000  uid 1000  pending  yes\n\
             api.a.test  http://127.0.0.1:3000  uid 1000  pending  yes"
        );
        assert_eq!(describe(&RouteList { routes: Vec::new() }), "No Routes.");
    }

    #[test]
    fn filters_are_escaped() {
        let args = ListArgs {
            zone: Some("a.test".into()),
            state: None,
            owner: Some("my app&x".into()),
            json: false,
        };
        assert_eq!(path(&args), "/v1/routes?zone=a.test&owner=my%20app%26x");
    }
}
