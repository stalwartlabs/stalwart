use flate2::{Compression, write::GzEncoder};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

fn main() {
    let out_dir = env::var("OUT_DIR").unwrap();
    let dest_path = Path::new(&out_dir).join("locales.rs");

    // Read the YAML file
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let repo_root = Path::new(&manifest_dir).parent().unwrap().parent().unwrap();
    let yaml_path = repo_root.join("resources/locales/i18n.yml");
    let yaml_content =
        fs::read_to_string(&yaml_path).unwrap_or_else(|_| panic!("Failed to read {yaml_path:?}"));

    let locales = parse_yaml(&yaml_content);

    let generated_code = generate_locale_code(
        &locales,
        &repo_root.join("resources/html-templates"),
        Path::new(&out_dir),
    );

    fs::write(&dest_path, generated_code).expect("Failed to write generated locales.");

    println!("cargo:rerun-if-changed={}", yaml_path.display());
}

fn parse_yaml(content: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut result: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current_key = None;

    for line in content.lines() {
        if let Some((key, value)) = line.split_once(':') {
            let is_translation = key
                .as_bytes()
                .first()
                .is_some_and(|&b| b.is_ascii_whitespace());
            let key = key.trim();
            if !key.starts_with('#') && !key.is_empty() {
                if !is_translation {
                    current_key = result.entry(key.replace('.', "_")).or_default().into();
                } else {
                    current_key
                        .as_mut()
                        .unwrap()
                        .insert(key.to_string(), value.trim().trim_matches('"').to_string());
                }
            }
        }
    }

    result
}

fn const_name(language: &str) -> String {
    language.to_uppercase().replace('-', "_")
}

const WEB_PREFIX: &str = "web_";
const WEB_SHARED: [(&str, &str); 2] = [("calendar_", "rrule_"), ("", "brand_")];
const WEB_PAGES: [&str; 5] = ["login", "calendar-rsvp", "booking", "poll", "signed-out"];
const WEB_HASH_PLACEHOLDER: &str = "L10N-HASH";
const WEB_HASH_LEN: usize = 12;
const WEB_KEY_ATTRIBUTE: &str = "data-t=\"";

fn web_name(key: &str) -> Option<&str> {
    key.strip_prefix(WEB_PREFIX).or_else(|| {
        WEB_SHARED.iter().find_map(|(strip, group)| {
            key.strip_prefix(strip)
                .filter(|name| name.starts_with(group))
        })
    })
}

fn json_escape(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("\\u003c"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

fn web_strings(locales: &BTreeMap<String, BTreeMap<String, String>>, lang: &str) -> String {
    let mut json = String::from("{");
    for (key, translations) in locales {
        let Some(name) = web_name(key) else {
            continue;
        };
        let value = translations
            .get(lang)
            .unwrap_or_else(|| panic!("Missing: {key} ({lang})"));
        if json.len() > 1 {
            json.push(',');
        }
        json.push('"');
        json.push_str(name);
        json.push_str("\":\"");
        json_escape(&mut json, value);
        json.push('"');
    }
    json.push('}');
    json
}

const PLURAL_CATEGORIES: [&str; 6] = ["zero", "one", "two", "few", "many", "other"];

const RTL_LANGUAGES: [&str; 10] = ["ar", "ckb", "dv", "fa", "he", "ps", "sd", "ug", "ur", "yi"];

fn direction(language: &str) -> &'static str {
    let tag = language.split(['-', '_']).next().unwrap_or(language);
    if RTL_LANGUAGES.contains(&tag) {
        "rtl"
    } else {
        "ltr"
    }
}

fn split_plural_forms(value: &str) -> Option<Vec<(&str, &str)>> {
    value
        .split(';')
        .map(|segment| {
            segment
                .split_once('=')
                .filter(|(name, _)| PLURAL_CATEGORIES.contains(name))
        })
        .collect()
}

fn plural_keys(locales: &BTreeMap<String, BTreeMap<String, String>>) -> HashSet<String> {
    let mut keys = HashSet::new();

    for (key, translations) in locales {
        if !translations
            .values()
            .any(|value| split_plural_forms(value).is_some())
        {
            continue;
        }

        for (language, value) in translations {
            let Some(forms) = split_plural_forms(value) else {
                panic!(
                    "{key}: {language} has no plural categories while other languages do: {value:?}"
                );
            };
            let mut seen = HashSet::new();
            for (name, _) in &forms {
                if !seen.insert(*name) {
                    panic!("{key}: {language} repeats the plural category {name:?}");
                }
            }
            if !seen.contains("other") {
                panic!("{key}: {language} is missing the required \"other\" plural category");
            }
        }

        keys.insert(key.clone());
    }

    keys
}

fn plural_forms_literal(value: &str) -> String {
    let forms = split_plural_forms(value).expect("validated above");
    let other = forms
        .iter()
        .find(|(name, _)| *name == "other")
        .map(|(_, text)| *text)
        .expect("validated above");

    let mut literal = String::from("PluralForms {");
    for category in PLURAL_CATEGORIES {
        let text = forms
            .iter()
            .find(|(name, _)| *name == category)
            .map_or(other, |(_, text)| *text);
        literal.push_str(&format!(" {category}: {text:?},"));
    }
    literal.push_str(" }");
    literal
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).expect("Failed to compress.");
    encoder.finish().expect("Failed to compress.")
}

fn write_web_strings(
    locales: &BTreeMap<String, BTreeMap<String, String>>,
    lang: &str,
    out_dir: &Path,
    hasher: &mut blake3::Hasher,
) -> String {
    let file_name = format!("web-{lang}.json.gz");
    let json = web_strings(locales, lang);
    hasher.update(lang.as_bytes());
    hasher.update(json.as_bytes());
    fs::write(out_dir.join(&file_name), gzip(json.as_bytes()))
        .expect("Failed to write web strings.");
    file_name
}

fn page_const_name(page: &str) -> String {
    page.to_uppercase().replace('-', "_")
}

fn check_page_keys(page: &str, html: &str, web_keys: &BTreeSet<&str>) {
    if html.matches("data-t=").count() != html.matches(WEB_KEY_ATTRIBUTE).count() {
        panic!("{page}.html.min has an unquoted data-t attribute");
    }
    for chunk in html.split(WEB_KEY_ATTRIBUTE).skip(1) {
        let key = chunk.split('"').next().unwrap_or_default();
        if !web_keys.contains(key) {
            panic!("{page}.html.min uses {key:?}, which is not a web key in i18n.yml");
        }
    }
}

fn write_web_pages(
    templates_dir: &Path,
    out_dir: &Path,
    hash: &str,
    web_keys: &BTreeSet<&str>,
    code: &mut String,
) {
    code.push_str(&format!("pub const WEB_HASH: &str = {hash:?};\n\n"));
    for page in WEB_PAGES {
        let path = templates_dir.join(format!("{page}.html.min"));
        println!("cargo:rerun-if-changed={}", path.display());
        let html = fs::read_to_string(&path).unwrap_or_else(|_| panic!("Failed to read {path:?}"));
        if !html.contains(WEB_HASH_PLACEHOLDER) {
            panic!("{page}.html.min has no {WEB_HASH_PLACEHOLDER} placeholder");
        }
        check_page_keys(page, &html, web_keys);
        let file_name = format!("{page}.html.gz");
        fs::write(
            out_dir.join(&file_name),
            gzip(html.replace(WEB_HASH_PLACEHOLDER, hash).as_bytes()),
        )
        .expect("Failed to write web page.");
        code.push_str(&format!(
            "pub static {}_PAGE: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{file_name}\"));\n",
            page_const_name(page)
        ));
    }
    code.push('\n');
}

fn generate_locale_code(
    locales: &BTreeMap<String, BTreeMap<String, String>>,
    templates_dir: &Path,
    out_dir: &Path,
) -> String {
    let mut code = String::new();
    let mut hasher = blake3::Hasher::new();
    let plural = plural_keys(locales);

    code.push_str("#[derive(Debug, Clone, Copy)]\n");
    code.push_str("pub struct PluralForms {\n");
    for category in PLURAL_CATEGORIES {
        code.push_str(&format!("    pub {category}: &'static str,\n"));
    }
    code.push_str("}\n\n");

    code.push_str("#[derive(Debug, Clone)]\n");
    code.push_str("pub struct Locale {\n");
    code.push_str("    pub name: &'static str,\n");
    code.push_str("    pub direction: &'static str,\n");
    code.push_str("    pub web: &'static [u8],\n");

    for key in locales.keys().filter(|key| !key.starts_with(WEB_PREFIX)) {
        let field_type = if plural.contains(key) {
            "PluralForms"
        } else {
            "&'static str"
        };
        code.push_str(&format!("    pub {key}: {field_type},\n"));
    }

    code.push_str("}\n\n");

    let mut languages = BTreeSet::new();
    for translations in locales.values() {
        for lang in translations.keys() {
            languages.insert(lang.clone());
        }
    }

    for lang in &languages {
        code.push_str(&format!(
            "pub static {}_LOCALES: Locale = Locale {{\n",
            const_name(lang)
        ));
        code.push_str(&format!("    name: {lang:?},\n"));
        code.push_str(&format!("    direction: {:?},\n", direction(lang)));
        code.push_str(&format!(
            "    web: include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{}\")),\n",
            write_web_strings(locales, lang, out_dir, &mut hasher)
        ));

        for (key, translations) in locales
            .iter()
            .filter(|(key, _)| !key.starts_with(WEB_PREFIX))
        {
            let value = translations
                .get(lang)
                .unwrap_or_else(|| panic!("Missing: {}", key));
            if plural.contains(key) {
                code.push_str(&format!("    {key}: {},\n", plural_forms_literal(value)));
            } else {
                code.push_str(&format!("    {key}: {value:?},\n"));
            }
        }

        code.push_str("};\n\n");
    }

    let hash = hasher.finalize().to_hex();
    let web_keys = locales.keys().filter_map(|key| web_name(key)).collect();
    write_web_pages(
        templates_dir,
        out_dir,
        &hash[..WEB_HASH_LEN],
        &web_keys,
        &mut code,
    );

    code.push_str(&format!(
        "pub static ALL_LOCALES: [&Locale; {}] = [\n",
        languages.len()
    ));
    for lang in &languages {
        code.push_str(&format!("    &{}_LOCALES,\n", const_name(lang)));
    }
    code.push_str("];\n\n");

    code.push_str("pub fn locale(name: &str) -> Option<&'static Locale> {\n");
    code.push_str("    hashify::map_ignore_case!(name.as_bytes(), &'static Locale,\n");
    for lang in &languages {
        code.push_str(&format!(
            "        \"{}\" => &{}_LOCALES,\n",
            lang,
            const_name(lang)
        ));
    }
    code.push_str("    )\n    .copied()\n");
    code.push_str("}\n\n");

    // Maps a bare language tag onto the regional locale shipped for it
    let mut by_language: Vec<(&str, &str)> = languages
        .iter()
        .map(|lang| (lang.split('-').next().unwrap_or(lang), lang.as_str()))
        .collect();
    by_language.sort_unstable();
    by_language.dedup_by_key(|(language, _)| *language);

    code.push_str("pub fn locale_by_language(language: &str) -> Option<&'static Locale> {\n");
    code.push_str("    hashify::map_ignore_case!(language.as_bytes(), &'static Locale,\n");
    for (language, lang) in by_language {
        code.push_str(&format!(
            "        \"{}\" => &{}_LOCALES,\n",
            language,
            const_name(lang)
        ));
    }
    code.push_str("    )\n    .copied()\n");
    code.push_str("}\n");
    code
}
