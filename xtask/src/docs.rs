//! The repository tracks only the public `README.md`, `docs/README.zh-CN.md`,
//! `SECURITY.md` and `docs/SECURITY.zh-CN.md` among Markdown files; `AGENTS.md`
//! and internal documentation bodies stay untracked outside Git. This gate
//! checks the local Git boundary without network access.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use comrak::{markdown_to_html, Options};
use html5gum::{Token, Tokenizer};
use regex::Regex;

const PUBLIC_MARKDOWN: &str = include_str!("../../scripts/public-markdown.json");
const AGENTS_TARGETS: &[&str] = &["index.md", "engineering.md", "backlog.md"];
const MAX_AGENTS_BYTES: usize = 2048;

pub fn run(root: &Path) -> Result<(), String> {
    let public: BTreeMap<&str, usize> = serde_json::from_str(PUBLIC_MARKDOWN)
        .map_err(|error| format!("invalid public Markdown manifest: {error}"))?;
    let output = Command::new("git")
        .current_dir(root)
        .args(["ls-files", "--cached", "-z"])
        .output()
        .map_err(|error| format!("cannot list tracked files: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cannot list tracked files: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let tracked = String::from_utf8(output.stdout)
        .map_err(|error| format!("tracked paths are not UTF-8: {error}"))?;
    let mut errors = Vec::new();
    for file in tracked.split('\0').filter(|file| !file.is_empty()) {
        // An unstaged removal is already absent from the candidate worktree.
        if root.join(file).exists() && is_internal_document(file, &public) {
            errors.push(format!(
                "{file}: internal documentation bodies and AGENTS.md must stay out of Git"
            ));
        }
    }
    for (file, max_bytes) in public {
        let text = super::read_text(&root.join(file))?;
        errors.extend(public_markdown_errors(file, &text, max_bytes));
    }
    let agents_path = root.join("AGENTS.md");
    if agents_path.is_file() {
        let agents = super::read_text(&agents_path)?;
        errors.extend(agents_errors(&agents, AGENTS_TARGETS));
    }
    if errors.is_empty() {
        eprintln!("documentation policy passed");
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

fn is_internal_document(file: &str, public: &BTreeMap<&str, usize>) -> bool {
    if public.contains_key(file) {
        return false;
    }
    let lower = file.to_ascii_lowercase();
    lower.starts_with("docs/")
        || [".md", ".markdown", ".mdx", ".rst", ".adoc", ".asciidoc"]
            .iter()
            .any(|extension| lower.ends_with(extension))
}

fn public_markdown_errors(name: &str, text: &str, max_bytes: usize) -> Vec<String> {
    let mut errors = Vec::new();
    if text.len() > max_bytes {
        errors.push(format!(
            "{name}: keep the public file within {max_bytes} bytes; keep internal documentation out of Git"
        ));
    }
    if let Err(error) = check_links(text) {
        errors.push(format!("{name}: {error}"));
    }
    errors
}

fn check_links(text: &str) -> Result<(), String> {
    let mut options = Options::default();
    options.extension.autolink = true;
    options.extension.table = true;
    // Preserve raw HTML and original URLs for inspection. This HTML is never displayed.
    options.render.r#unsafe = true;
    let html = markdown_to_html(text, &options);
    let scheme = Regex::new(r"^[A-Za-z][A-Za-z0-9+.\-]*:").expect("valid URI scheme pattern");
    for token in Tokenizer::new(html.as_str()).flatten() {
        if let Token::StartTag(tag) = token {
            for (name, value) in tag.attributes {
                if !matches!(name.as_slice(), b"href" | b"src") {
                    continue;
                }
                let value = String::from_utf8_lossy(&value);
                let target = value.trim();
                if target.starts_with("//")
                    || scheme
                        .find(target)
                        .is_some_and(|s| !s.as_str().eq_ignore_ascii_case("https:"))
                {
                    return Err(format!("external link must use https:// ({target})"));
                }
            }
        }
    }
    Ok(())
}

fn agents_errors(text: &str, targets: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    if text.len() > MAX_AGENTS_BYTES {
        errors.push(format!(
            "AGENTS.md: keep the entry point within {MAX_AGENTS_BYTES} bytes; keep documentation bodies outside AGENTS.md"
        ));
    }
    for target in targets {
        let suffix = format!("/docs/{target})");
        let has_markdown_link = text.split("](").skip(1).any(|rest| {
            rest.find(')')
                .is_some_and(|end| format!("]({}", &rest[..=end]).ends_with(&suffix))
        });
        if !has_markdown_link {
            errors.push(format!("AGENTS.md: missing entry link to {target}"));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permits_only_public_root_markdown_and_non_document_inputs() {
        let public = serde_json::from_str(PUBLIC_MARKDOWN).unwrap();
        for path in [
            "README.md",
            "docs/README.zh-CN.md",
            "SECURITY.md",
            "docs/SECURITY.zh-CN.md",
            "LICENSE",
            "desktop/egrio/src/windows/bindings.txt",
            "scripts/workspace-dependency-policy.json",
            "crates/egrio-core/src/lib.rs",
        ] {
            assert!(!is_internal_document(path, &public), "{path}");
        }
        for path in [
            "AGENTS.md",
            "CONTRIBUTING.md",
            "docs/index.md",
            "docs/index.json",
            "crates/egrio-core/README.md",
            "desktop/AGENTS.md",
            "notes.MD",
            "design/spec.markdown",
            "design/spec.mdx",
            "design/spec.rst",
            "design/spec.adoc",
            "design/spec.asciidoc",
        ] {
            assert!(is_internal_document(path, &public), "{path}");
        }
    }

    #[test]
    fn checks_rendered_destinations_and_allows_protocol_examples() {
        let examples = "`socks5://127.0.0.1:7890`\n\n```text\n[x](http://example.org)\n```\n\n[License](../LICENSE) [more](#use) [web](https://example.org/?example=ss://host)";
        assert!(check_links(examples).is_ok());
        for link in [
            "[x](socks5://localhost)",
            "![x](file:///image.png)",
            "http://example.org",
            "[x][ref]\n\n[ref]: http://example.org",
            "<a HREF='http://example.org'>site</a>",
            "<img src=//example.org/x.png>",
        ] {
            assert!(check_links(link).is_err(), "{link}");
        }
    }

    #[test]
    fn checks_public_markdown_and_local_agents_entry_links() {
        let public: BTreeMap<&str, usize> = serde_json::from_str(PUBLIC_MARKDOWN).unwrap();
        assert!(public_markdown_errors(
            "README.md",
            "# Egrio\n\n[Releases](https://github.com/xinvexo/egrio/releases)\n",
            public["README.md"]
        )
        .is_empty());
        assert_eq!(
            public_markdown_errors(
                "README.md",
                "# Egrio\n\n[Internal](private-kb://~/projects/egrio/docs/index.md)\n",
                public["README.md"]
            )
            .len(),
            1
        );
        assert_eq!(
            public_markdown_errors(
                "SECURITY.md",
                &format!("# Security\n{}", "x".repeat(public["SECURITY.md"])),
                public["SECURITY.md"]
            )
            .len(),
            1
        );

        let root = "kb://~/projects/egrio/docs/";
        let agents = format!(
            "# Egrio\n\n[Index]({root}index.md)\n[Rules]({root}engineering.md)\n[Backlog]({root}backlog.md)\n"
        );
        assert!(agents_errors(&agents, AGENTS_TARGETS).is_empty());
        assert_eq!(
            agents_errors(
                &format!("# Egrio\n\n[Index]({root}index.md)\n"),
                AGENTS_TARGETS
            )
            .len(),
            2
        );
        let unlinked = format!("# Egrio\n\n`{root}index.md`\n");
        assert_eq!(agents_errors(&unlinked, &["index.md"]).len(), 1);
    }

    #[test]
    fn rejects_document_bodies_appended_to_agents_entry_point() {
        let root = "kb://~/projects/egrio/docs/";
        let text = format!(
            "# Egrio\n\n[Index]({root}index.md)\n[Rules]({root}engineering.md)\n[Backlog]({root}backlog.md)\n{}",
            "x".repeat(MAX_AGENTS_BYTES)
        );
        let errors = agents_errors(&text, AGENTS_TARGETS);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("keep documentation bodies outside AGENTS.md"));
    }
}
