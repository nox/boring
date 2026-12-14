use anyhow::{anyhow, bail, Context, Result};
use boring_bindgen::{check_requested, workspace_root, write_or_check};
use quote::ToTokens;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use syn::{Expr, Fields, ForeignItem, Item, Type, Visibility};

#[derive(Debug, Deserialize)]
struct ItemsConfig {
    expected_api_version: u32,
    optional_headers: Vec<String>,
    #[serde(default)]
    anon_enums: BTreeMap<String, String>,
    #[serde(default)]
    platform_types: BTreeMap<String, PlatformType>,
    #[serde(default)]
    ignore: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Symbols {
    always: Vec<String>,
    #[serde(default)]
    rpk: Vec<String>,
    #[serde(default, rename = "underscore-wildcards")]
    underscore_wildcards: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PlatformType {
    PointerWidthUint,
    Struct,
    Typedef,
    Union,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
struct Scope {
    test: bool,
    feature: Option<String>,
}

type EnumGroups = BTreeMap<Scope, BTreeMap<String, BTreeMap<String, Expr>>>;

#[derive(Clone, Debug)]
struct Reference {
    scope: Scope,
    member: Option<String>,
}

enum TypeCategory {
    Struct,
    Union,
    Opaque,
    Alias,
    Bitfield,
    CTypedef,
}

#[derive(Default)]
struct Bindings {
    functions: BTreeMap<String, syn::Signature>,
    structs: BTreeMap<String, syn::ItemStruct>,
    unions: BTreeMap<String, syn::ItemUnion>,
    aliases: BTreeMap<String, Type>,
    constants: BTreeMap<String, (Type, Expr)>,
    associated_constants: BTreeMap<String, BTreeMap<String, Expr>>,
    methods: BTreeMap<String, BTreeMap<String, syn::ImplItemFn>>,
}

impl Bindings {
    fn merge(&mut self, other: Self) {
        self.functions.extend(other.functions);
        self.structs.extend(other.structs);
        self.unions.extend(other.unions);
        self.aliases.extend(other.aliases);
        self.constants.extend(other.constants);
        for (owner, constants) in other.associated_constants {
            self.associated_constants
                .entry(owner)
                .or_default()
                .extend(constants);
        }
        for (owner, methods) in other.methods {
            self.methods.entry(owner).or_default().extend(methods);
        }
    }

    fn public_names(&self, ignore: &BTreeSet<String>) -> BTreeSet<String> {
        self.functions
            .keys()
            .chain(self.structs.keys())
            .chain(self.unions.keys())
            .chain(self.aliases.keys())
            .chain(self.constants.keys())
            .chain(self.associated_constants.keys())
            .filter(|name| {
                !ignore.contains(*name)
                    && name.as_str() != "_"
                    && !name.contains("__bindgen_")
                    && !name.starts_with("_bindgen_ty_")
                    && !name.starts_with("__Bindgen")
            })
            .cloned()
            .collect()
    }
}

fn main() -> Result<()> {
    let root = workspace_root();
    let check = check_requested();
    let config_path = root.join("boring-bindgen/src/ffi-items-config.yaml");
    let items_config: ItemsConfig = serde_yaml::from_str(
        &fs::read_to_string(&config_path)
            .with_context(|| format!("could not read {}", config_path.display()))?,
    )?;
    let bindings_paths = find_bindings(&root)?;
    let (_, base_path) = bindings_paths
        .first()
        .ok_or_else(|| anyhow!("no generated bindings were found"))?;
    let references = symbol_references(
        &root.join("boring-bindgen/src/ffi-symbols.yaml"),
        &items_config,
    )?;
    let mut bindings = Bindings::default();
    for (_, path) in &bindings_paths {
        bindings.merge(parse_bindings(path)?);
    }
    let listed = references.keys().cloned().collect::<BTreeSet<_>>();
    let unlisted = bindings
        .public_names(&items_config.ignore)
        .difference(&listed)
        .cloned()
        .collect::<Vec<_>>();
    if !unlisted.is_empty() {
        bail!(
            "generated bindings missing from ffi-symbols.yaml: {}",
            unlisted.join(", ")
        );
    }
    let clang = clang_metadata(
        &find_include_path(base_path)?,
        &root.join("boring-sys/generated/ffi_items.h"),
        &items_config.optional_headers,
    )?;
    let generated = generate_file(&references, &bindings, &clang, &items_config)?;
    write_or_check(
        &root.join("boring-bindgen/src/ffi_items.rs"),
        &generated,
        check,
    )?;

    validate_api_version(&items_config, &find_include_path(base_path)?)
}

fn symbol_references(
    path: &Path,
    config: &ItemsConfig,
) -> Result<BTreeMap<String, Vec<Reference>>> {
    let symbols: Symbols = serde_yaml::from_str(
        &fs::read_to_string(path).with_context(|| format!("could not read {}", path.display()))?,
    )?;
    let mut result: BTreeMap<String, Vec<Reference>> = BTreeMap::new();
    for (scope, symbols) in [
        (Scope::default(), symbols.always),
        (
            Scope {
                test: false,
                feature: Some("rpk".to_owned()),
            },
            symbols.rpk,
        ),
        (
            Scope {
                test: false,
                feature: Some("underscore-wildcards".to_owned()),
            },
            symbols.underscore_wildcards,
        ),
    ] {
        for symbol in symbols {
            if config.ignore.contains(&symbol) {
                bail!("ignored FFI item `{symbol}` must not appear in ffi-symbols.yaml");
            }
            if result.contains_key(&symbol) {
                bail!("duplicate FFI symbol `{symbol}`");
            }
            result.entry(symbol).or_default().push(Reference {
                scope: scope.clone(),
                member: None,
            });
        }
    }
    Ok(result)
}

fn parse_bindings(path: &Path) -> Result<Bindings> {
    let source = fs::read_to_string(path)
        .with_context(|| format!("could not read bindings at {}", path.display()))?;
    let file = syn::parse_file(&source).context("could not parse generated bindings")?;
    let mut result = Bindings::default();
    for item in file.items {
        match item {
            Item::ForeignMod(item) => {
                for foreign in item.items {
                    if let ForeignItem::Fn(function) = foreign {
                        result
                            .functions
                            .insert(function.sig.ident.to_string(), function.sig);
                    }
                }
            }
            Item::Struct(item) => {
                result.structs.insert(item.ident.to_string(), item);
            }
            Item::Union(item) => {
                result.unions.insert(item.ident.to_string(), item);
            }
            Item::Type(item) => {
                result.aliases.insert(item.ident.to_string(), *item.ty);
            }
            Item::Const(item) => {
                result
                    .constants
                    .insert(item.ident.to_string(), (*item.ty, *item.expr));
            }
            Item::Impl(item) => {
                let Type::Path(owner) = *item.self_ty else {
                    continue;
                };
                let Some(owner) = owner.path.get_ident() else {
                    continue;
                };
                let owner = owner.to_string();
                for child in item.items {
                    match child {
                        syn::ImplItem::Const(constant) => {
                            result
                                .associated_constants
                                .entry(owner.clone())
                                .or_default()
                                .insert(constant.ident.to_string(), constant.expr);
                        }
                        syn::ImplItem::Fn(method) => {
                            result
                                .methods
                                .entry(owner.clone())
                                .or_default()
                                .insert(method.sig.ident.to_string(), method);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(result)
}

#[derive(Default)]
struct ClangMetadata {
    records: BTreeMap<String, CRecord>,
    typedef_enums: BTreeSet<String>,
    typedef_records: BTreeSet<String>,
    function_typedefs: BTreeSet<String>,
    const_typedefs: BTreeSet<String>,
}

#[derive(Clone)]
struct CRecord {
    fields: Vec<CField>,
}

#[derive(Clone)]
struct CField {
    name: Option<String>,
    ty: String,
    bit_width: Option<u64>,
}

fn clang_metadata(
    include: &Path,
    header: &Path,
    optional_headers: &[String],
) -> Result<ClangMetadata> {
    let clang = std::env::var_os("CLANG_PATH").unwrap_or_else(|| "clang".into());
    let mut command = Command::new(clang);
    command.args(["-Xclang", "-ast-dump=json", "-fsyntax-only", "-x", "c"]);
    for header in optional_headers {
        command.arg("-include").arg(format!("openssl/{header}"));
    }
    let output = command
        .arg(header)
        .arg("-I")
        .arg(include)
        .output()
        .context("could not run clang for FFI item metadata")?;
    if !output.status.success() {
        bail!(
            "clang could not parse FFI item headers:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let root: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("could not parse clang AST JSON")?;
    let mut metadata = ClangMetadata::default();
    collect_clang_metadata(&root, &mut metadata);
    Ok(metadata)
}

fn collect_clang_metadata(node: &serde_json::Value, metadata: &mut ClangMetadata) {
    let kind = node.get("kind").and_then(serde_json::Value::as_str);
    if kind == Some("TypedefDecl")
        && !contains_clang_kind(node, "FunctionProtoType")
        && node
            .get("type")
            .and_then(|ty| ty.get("qualType"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|ty| ty.starts_with("const "))
    {
        if let Some(name) = node.get("name").and_then(serde_json::Value::as_str) {
            metadata.const_typedefs.insert(name.to_owned());
        }
    }
    if kind == Some("RecordDecl")
        && node
            .get("completeDefinition")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    {
        if let Some(name) = node.get("name").and_then(serde_json::Value::as_str) {
            let fields = node
                .get("inner")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter(|child| {
                    child.get("kind").and_then(serde_json::Value::as_str) == Some("FieldDecl")
                })
                .map(|field| CField {
                    name: field
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned),
                    ty: field
                        .get("type")
                        .and_then(|ty| ty.get("qualType"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    bit_width: field
                        .get("isBitfield")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                        .then(|| clang_constant_value(field))
                        .flatten(),
                })
                .collect();
            metadata.records.insert(name.to_owned(), CRecord { fields });
        }
    } else if kind == Some("TypedefDecl") && contains_clang_kind(node, "FunctionProtoType") {
        let is_direct_function = node
            .get("type")
            .and_then(|ty| ty.get("qualType"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|ty| !ty.contains("(*"));
        if is_direct_function {
            if let Some(name) = node.get("name").and_then(serde_json::Value::as_str) {
                metadata.function_typedefs.insert(name.to_owned());
            }
        }
    } else if kind == Some("TypedefDecl") && contains_clang_kind(node, "EnumType") {
        if let Some(name) = node.get("name").and_then(serde_json::Value::as_str) {
            metadata.typedef_enums.insert(name.to_owned());
        }
    } else if kind == Some("TypedefDecl") && contains_clang_kind(node, "RecordType") {
        if let Some(name) = node.get("name").and_then(serde_json::Value::as_str) {
            metadata.typedef_records.insert(name.to_owned());
        }
    }
    if let Some(children) = node.get("inner").and_then(serde_json::Value::as_array) {
        for child in children {
            collect_clang_metadata(child, metadata);
        }
    }
}

fn contains_clang_kind(node: &serde_json::Value, expected: &str) -> bool {
    node.get("kind").and_then(serde_json::Value::as_str) == Some(expected)
        || node
            .get("inner")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|children| {
                children
                    .iter()
                    .any(|child| contains_clang_kind(child, expected))
            })
}

fn clang_constant_value(node: &serde_json::Value) -> Option<u64> {
    if let Some(value) = node.get("value").and_then(serde_json::Value::as_str) {
        return value.parse().ok();
    }
    node.get("inner")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .find_map(clang_constant_value)
}

fn anonymous_enum_owners(
    bindings: &Bindings,
    config: &ItemsConfig,
) -> Result<BTreeMap<String, String>> {
    let mut owners = BTreeMap::new();
    let mut stable_names = BTreeSet::new();
    for (sentinel, stable) in &config.anon_enums {
        syn::parse_str::<syn::Ident>(stable)
            .with_context(|| format!("invalid anonymous enum name `{stable}`"))?;
        if !stable_names.insert(stable) {
            bail!("duplicate anonymous enum name `{stable}`");
        }
        let (ty, _) = bindings
            .constants
            .get(sentinel)
            .ok_or_else(|| anyhow!("anonymous enum sentinel `{sentinel}` was not generated"))?;
        let generated = type_name(ty).ok_or_else(|| {
            anyhow!("anonymous enum sentinel `{sentinel}` does not use a named Rust type")
        })?;
        if !generated.starts_with("_bindgen_ty_") || !bindings.structs.contains_key(&generated) {
            bail!("anonymous enum sentinel `{sentinel}` uses unexpected type `{generated}`");
        }
        if let Some(previous) = owners.insert(generated.clone(), stable.clone()) {
            bail!("anonymous enum `{generated}` is configured as both `{previous}` and `{stable}`");
        }
    }
    Ok(owners)
}

fn type_name(ty: &Type) -> Option<String> {
    let Type::Path(path) = ty else {
        return None;
    };
    path.path.get_ident().map(ToString::to_string)
}

fn anonymous_enum_value(expression: &Expr, generated: &str, stable: &str) -> Result<Expr> {
    let Expr::Call(call) = expression else {
        bail!("anonymous enum `{stable}` value is not a constructor call");
    };
    let Expr::Path(constructor) = &*call.func else {
        bail!("anonymous enum `{stable}` value has an unexpected constructor");
    };
    if !constructor.path.is_ident(generated) || call.args.len() != 1 {
        bail!("anonymous enum `{stable}` value has an unexpected constructor");
    }
    Ok(call.args.first().expect("one argument").clone())
}

fn generate_file(
    references: &BTreeMap<String, Vec<Reference>>,
    bindings: &Bindings,
    clang: &ClangMetadata,
    config: &ItemsConfig,
) -> Result<String> {
    let mut functions: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut structs: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut unions: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut opaques: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut aliases: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut bitfields: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut c_typedefs: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut c_function_typedefs: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut c_const_typedefs: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut enums: EnumGroups = BTreeMap::new();
    let mut anon_enums: EnumGroups = BTreeMap::new();
    let mut constants: BTreeMap<Scope, Vec<String>> = BTreeMap::new();
    let mut unresolved = Vec::new();
    let anonymous_enum_owners = anonymous_enum_owners(bindings, config)?;

    for (name, refs) in references {
        let scopes = refs
            .iter()
            .map(|reference| reference.scope.clone())
            .collect::<BTreeSet<_>>();
        if let Some(signature) = bindings.functions.get(name) {
            let declaration = function_declaration(signature)?;
            for scope in scopes {
                functions
                    .entry(scope)
                    .or_default()
                    .push(declaration.clone());
            }
            continue;
        }

        if let Some((ty, expression)) = bindings.constants.get(name) {
            if let Some(generated) = type_name(ty) {
                if let Some(stable) = anonymous_enum_owners.get(&generated) {
                    let expression = anonymous_enum_value(expression, &generated, stable)?;
                    for scope in scopes {
                        anon_enums
                            .entry(scope)
                            .or_default()
                            .entry(stable.clone())
                            .or_default()
                            .insert(name.clone(), expression.clone());
                    }
                    continue;
                }
            }
        }

        let members = refs
            .iter()
            .filter_map(|reference| reference.member.clone())
            .collect::<BTreeSet<_>>();
        if let Some(available) = bindings.associated_constants.get(name) {
            let selected = if members.is_empty() {
                available.clone()
            } else {
                members
                    .iter()
                    .map(|member| {
                        available
                            .get(member)
                            .cloned()
                            .map(|expression| (member.clone(), expression))
                            .ok_or_else(|| {
                                anyhow!("missing {name}::{member} in generated bindings")
                            })
                    })
                    .collect::<Result<BTreeMap<_, _>>>()?
            };
            for scope in scopes {
                enums
                    .entry(scope)
                    .or_default()
                    .entry(name.clone())
                    .or_default()
                    .extend(selected.clone());
            }
            continue;
        }

        if bindings.structs.contains_key(name)
            || bindings.unions.contains_key(name)
            || bindings.aliases.contains_key(name)
            || name == "BN_ULONG"
        {
            if let Some(platform_type) = config.platform_types.get(name) {
                if *platform_type == PlatformType::PointerWidthUint {
                    for scope in &scopes {
                        for (width, ty) in [("64", "u64"), ("32", "u32")] {
                            aliases.entry(Scope::default()).or_default().push(
                                conditional_declaration(
                                    scope,
                                    &format!("target_pointer_width = \"{width}\""),
                                    &format!("type {name} = {ty};"),
                                ),
                            );
                        }
                    }
                }
                continue;
            }
            let declarations =
                if let Some(declarations) = record_declarations(name, bindings, clang)? {
                    declarations
                } else {
                    vec![type_declaration(name, bindings)?]
                };
            for scope in scopes {
                for (category, declaration) in &declarations {
                    match category {
                        TypeCategory::Struct => structs.entry(scope.clone()).or_default(),
                        TypeCategory::Union => unions.entry(scope.clone()).or_default(),
                        TypeCategory::Opaque => opaques.entry(scope.clone()).or_default(),
                        TypeCategory::Alias => aliases.entry(scope.clone()).or_default(),
                        TypeCategory::Bitfield => bitfields.entry(scope.clone()).or_default(),
                        TypeCategory::CTypedef => c_typedefs.entry(scope.clone()).or_default(),
                    }
                    .push(declaration.clone());
                }
            }
            continue;
        }

        if let Some((ty, expression)) = bindings.constants.get(name) {
            let declaration = constant_declaration(name, ty, expression)?;
            for scope in scopes {
                constants
                    .entry(scope)
                    .or_default()
                    .push(declaration.clone());
            }
            continue;
        }
        unresolved.push(name.clone());
    }
    for (scope, declarations) in &aliases {
        for declaration in declarations {
            let Some(name) = declaration
                .strip_prefix("type ")
                .and_then(|declaration| declaration.split_once(" = "))
                .map(|(name, _)| name)
            else {
                continue;
            };
            if clang.function_typedefs.contains(name) {
                c_function_typedefs
                    .entry(scope.clone())
                    .or_default()
                    .push(format!("type {name};"));
            }
            if clang.const_typedefs.contains(name) {
                c_const_typedefs
                    .entry(scope.clone())
                    .or_default()
                    .push(format!("type {name};"));
            }
        }
    }
    if !unresolved.is_empty() {
        bail!("unresolved FFI references: {}", unresolved.join(", "));
    }

    let (enums, typedef_enums) = partition_enums(enums, &clang.typedef_enums);
    Ok(format!(
        "// @generated by boring-bindgen. Do not edit.\n//\n// This broad snapshot preserves the current public FFI surface. A future major\n// version may limit it to the surface actually used by `boring`. It is marked\n// as generated because its current size makes human review impractical.\n\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        item_section("functions", render_declarations(functions)),
        item_section("structs", render_declarations(structs)),
        item_section("unions", render_declarations(unions)),
        item_section("opaques", render_declarations(opaques)),
        item_section("aliases", render_declarations(aliases)),
        item_section("enums", render_enums(enums)?),
        item_section("anon_enums", render_enums(anon_enums)?),
        item_section("typedef_enums", render_enums(typedef_enums)?),
        item_section("constants", render_declarations(constants)),
        item_section("bitfields", render_declarations(bitfields)),
        item_section("c_typedefs", render_declarations(c_typedefs)),
        item_section(
            "c_function_typedefs",
            render_declarations(c_function_typedefs),
        ),
        item_section(
            "c_const_typedefs",
            render_declarations(c_const_typedefs),
        ),
    ))
}

fn partition_enums(
    groups: EnumGroups,
    c_typedef_enums: &BTreeSet<String>,
) -> (EnumGroups, EnumGroups) {
    let mut enums: EnumGroups = BTreeMap::new();
    let mut typedef_enums: EnumGroups = BTreeMap::new();
    for (scope, values) in groups {
        for (name, variants) in values {
            let destination = if c_typedef_enums.contains(&name) {
                &mut typedef_enums
            } else {
                &mut enums
            };
            destination
                .entry(scope.clone())
                .or_default()
                .insert(name, variants);
        }
    }
    (enums, typedef_enums)
}

fn record_declarations(
    name: &str,
    bindings: &Bindings,
    clang: &ClangMetadata,
) -> Result<Option<Vec<(TypeCategory, String)>>> {
    if name == "_STACK" {
        return Ok(None);
    }
    let mut current = name.to_owned();
    let mut seen = BTreeSet::new();
    let mut declarations = Vec::new();
    while let Some(ty) = bindings.aliases.get(&current) {
        let Type::Path(path) = ty else {
            return Ok(None);
        };
        let Some(target) = path.path.get_ident() else {
            return Ok(None);
        };
        if !seen.insert(current.clone()) {
            bail!("type alias cycle involving {current}");
        }
        let mut ty = ty.clone();
        normalize_type(&mut ty);
        declarations.push((
            TypeCategory::Alias,
            format!("type {current} = {};", compact_tokens(&ty)),
        ));
        current = target.to_string();
    }
    if !bindings.structs.contains_key(&current) && !bindings.unions.contains_key(&current) {
        return Ok(None);
    }
    collect_record_declarations(&current, bindings, clang, &mut declarations, &mut seen)?;
    Ok(Some(declarations))
}

fn collect_record_declarations(
    name: &str,
    bindings: &Bindings,
    clang: &ClangMetadata,
    declarations: &mut Vec<(TypeCategory, String)>,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    if !seen.insert(name.to_owned()) {
        return Ok(());
    }
    let fields = if let Some(record) = bindings.structs.get(name) {
        declarations.extend(struct_declarations(
            name,
            record,
            clang.records.get(name),
            clang.typedef_records.contains(name),
            bindings.methods.get(name),
        )?);
        match &record.fields {
            Fields::Named(fields) => fields.named.iter().map(|field| &field.ty).collect(),
            _ => Vec::new(),
        }
    } else if let Some(record) = bindings.unions.get(name) {
        declarations.push(union_declaration(name, record)?);
        if clang.typedef_records.contains(name) {
            declarations.push((TypeCategory::CTypedef, format!("union {name};")));
        }
        record.fields.named.iter().map(|field| &field.ty).collect()
    } else {
        return Ok(());
    };
    for ty in fields {
        for dependency in type_dependencies(ty) {
            if dependency.contains("__bindgen_") {
                collect_record_declarations(&dependency, bindings, clang, declarations, seen)?;
            }
        }
    }
    Ok(())
}

fn type_dependencies(ty: &Type) -> BTreeSet<String> {
    struct Visitor(BTreeSet<String>);

    impl<'ast> syn::visit::Visit<'ast> for Visitor {
        fn visit_type_path(&mut self, ty: &'ast syn::TypePath) {
            if let Some(name) = ty.path.get_ident() {
                self.0.insert(name.to_string());
            }
            syn::visit::visit_type_path(self, ty);
        }
    }

    let mut visitor = Visitor(BTreeSet::new());
    syn::visit::Visit::visit_type(&mut visitor, ty);
    visitor.0
}

fn struct_declarations(
    name: &str,
    record: &syn::ItemStruct,
    c_record: Option<&CRecord>,
    is_c_typedef: bool,
    methods: Option<&BTreeMap<String, syn::ImplItemFn>>,
) -> Result<Vec<(TypeCategory, String)>> {
    let public = match &record.fields {
        Fields::Named(fields) => fields
            .named
            .iter()
            .filter(|field| matches!(field.vis, Visibility::Public(_)))
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    if public.is_empty() {
        return Ok(vec![(TypeCategory::Opaque, format!("struct {name};"))]);
    }
    if c_record.is_none() && !is_c_typedef && !name.contains("__bindgen_") {
        return Ok(vec![(TypeCategory::Opaque, format!("struct {name};"))]);
    }
    let bitfields = c_record
        .map(|record| {
            record
                .fields
                .iter()
                .filter(|field| field.bit_width.is_some())
                .cloned()
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let has_bindgen_bitfield = public.iter().any(|field| {
        field
            .ident
            .as_ref()
            .is_some_and(|ident| ident.to_string().starts_with("_bitfield_"))
    });
    if has_bindgen_bitfield {
        if bitfields.is_empty()
            || bitfields.iter().any(|field| {
                field.bit_width != Some(1) || field.ty != "unsigned int" || field.name.is_none()
            })
        {
            bail!("unsupported bitfield layout in {name}");
        }
        let first_bitfield = c_record
            .expect("bitfield metadata exists")
            .fields
            .iter()
            .position(|field| field.bit_width.is_some())
            .expect("bitfield exists");
        if c_record
            .expect("bitfield metadata exists")
            .fields
            .iter()
            .skip(first_bitfield)
            .any(|field| field.bit_width.is_none())
        {
            bail!("only trailing bitfields are supported in {name}");
        }
    }
    let storage = public
        .iter()
        .filter_map(|field| {
            let name = field.ident.as_ref()?.to_string();
            name.starts_with("_bitfield_").then_some(name)
        })
        .collect::<Vec<_>>();
    if storage.len() > 1 {
        bail!("multiple bitfield storage fields are not supported in {name}");
    }
    let fields = public
        .into_iter()
        .filter_map(|field| {
            let ident = field.ident.as_ref().expect("named field");
            let ident_string = ident.to_string();
            if has_bindgen_bitfield && ident_string.starts_with("__bindgen_padding_") {
                return None;
            }
            if has_bindgen_bitfield && ident_string.starts_with("_bitfield_") {
                return None;
            }
            let mut ty = field.ty.clone();
            normalize_type(&mut ty);
            Some(format!("    {ident}: {},", compact_tokens(&ty)))
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut declarations = vec![(
        TypeCategory::Struct,
        format!("struct {name} {{\n{fields}\n}}"),
    )];
    if is_c_typedef {
        declarations.push((TypeCategory::CTypedef, format!("struct {name};")));
    }
    if let Some(storage) = storage.first() {
        validate_bitfield_accessors(name, storage, &bitfields, methods)?;
        let fields = bitfields
            .iter()
            .map(|field| {
                format!(
                    "        {}: c_uint,",
                    field.name.as_deref().expect("validated bitfield name")
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        declarations.push((
            TypeCategory::Bitfield,
            format!("struct {name} {{\n    {storage} {{\n{fields}\n    }}\n}}"),
        ));
    }
    Ok(declarations)
}

fn validate_bitfield_accessors(
    owner: &str,
    storage: &str,
    fields: &[CField],
    methods: Option<&BTreeMap<String, syn::ImplItemFn>>,
) -> Result<()> {
    let methods = methods.ok_or_else(|| anyhow!("missing bitfield accessors for {owner}"))?;
    let mut observed = methods
        .values()
        .filter_map(|method| {
            bitfield_access(method, "get_const")
                .filter(|(field, _, _)| field == storage)
                .map(|(_, offset, width)| (offset, width, method))
        })
        .collect::<Vec<_>>();
    observed.sort_by_key(|(offset, _, _)| *offset);
    let start = observed
        .first()
        .map(|(offset, _, _)| *offset)
        .ok_or_else(|| anyhow!("missing accessors for {owner}.{storage}"))?;
    if observed.len() != fields.len() {
        bail!(
            "bitfield accessor count changed for {owner}.{storage}: expected {}, found {}",
            fields.len(),
            observed.len()
        );
    }
    let mut expected_offset = 0;
    for (field, (offset, width, getter)) in fields.iter().zip(observed) {
        let name = field.name.as_deref().expect("validated bitfield name");
        let expected_width = field.bit_width.expect("validated bitfield width");
        if getter.sig.ident != name
            || offset - start != expected_offset
            || width != expected_width
            || !getter_signature_matches(getter)
        {
            bail!("bitfield getter changed for {owner}.{storage}.{name}");
        }
        let setter = methods
            .get(&format!("set_{name}"))
            .ok_or_else(|| anyhow!("missing bitfield setter for {owner}.{storage}.{name}"))?;
        if !setter_signature_matches(setter)
            || bitfield_access(setter, "set_const") != Some((storage.to_owned(), offset, width))
        {
            bail!("bitfield setter changed for {owner}.{storage}.{name}");
        }
        expected_offset += expected_width;
    }
    Ok(())
}

fn bitfield_access(method: &syn::ImplItemFn, operation: &str) -> Option<(String, u64, u64)> {
    struct Visitor<'a> {
        operation: &'a str,
        result: Option<(String, u64, u64)>,
    }

    impl<'ast> syn::visit::Visit<'ast> for Visitor<'_> {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if call.method == self.operation {
                let syn::Expr::Field(receiver) = &*call.receiver else {
                    return;
                };
                let syn::Member::Named(storage) = &receiver.member else {
                    return;
                };
                let Some(turbofish) = &call.turbofish else {
                    return;
                };
                let arguments = turbofish.args.iter().collect::<Vec<_>>();
                if arguments.len() != 2 {
                    return;
                }
                let (syn::GenericArgument::Const(offset), syn::GenericArgument::Const(width)) =
                    (arguments[0], arguments[1])
                else {
                    return;
                };
                let (Some(offset), Some(width)) =
                    (integer_expression(offset), integer_expression(width))
                else {
                    return;
                };
                self.result = Some((storage.to_string(), offset, width));
                return;
            }
            syn::visit::visit_expr_method_call(self, call);
        }
    }

    let mut visitor = Visitor {
        operation,
        result: None,
    };
    syn::visit::Visit::visit_block(&mut visitor, &method.block);
    visitor.result
}

fn integer_expression(expression: &Expr) -> Option<u64> {
    let Expr::Lit(expression) = expression else {
        return None;
    };
    let syn::Lit::Int(value) = &expression.lit else {
        return None;
    };
    value.base10_parse().ok()
}

fn getter_signature_matches(method: &syn::ImplItemFn) -> bool {
    let mut inputs = method.sig.inputs.iter();
    let receiver = matches!(
        inputs.next(),
        Some(syn::FnArg::Receiver(receiver))
            if receiver.reference.is_some() && receiver.mutability.is_none()
    );
    let output = match &method.sig.output {
        syn::ReturnType::Type(_, ty) => normalized_type((**ty).clone()) == "c_uint",
        syn::ReturnType::Default => false,
    };
    receiver && inputs.next().is_none() && output
}

fn setter_signature_matches(method: &syn::ImplItemFn) -> bool {
    let mut inputs = method.sig.inputs.iter();
    let receiver = matches!(
        inputs.next(),
        Some(syn::FnArg::Receiver(receiver))
            if receiver.reference.is_some() && receiver.mutability.is_some()
    );
    let value = matches!(
        inputs.next(),
        Some(syn::FnArg::Typed(value)) if normalized_type((*value.ty).clone()) == "c_uint"
    );
    receiver
        && value
        && inputs.next().is_none()
        && matches!(method.sig.output, syn::ReturnType::Default)
}

fn normalized_type(mut ty: Type) -> String {
    normalize_type(&mut ty);
    compact_tokens(&ty)
}

fn union_declaration(name: &str, record: &syn::ItemUnion) -> Result<(TypeCategory, String)> {
    let fields = record
        .fields
        .named
        .iter()
        .filter(|field| matches!(field.vis, Visibility::Public(_)))
        .map(|field| {
            let ident = field.ident.as_ref().expect("named field");
            let mut ty = field.ty.clone();
            normalize_type(&mut ty);
            format!("    {ident}: {},", compact_tokens(&ty))
        })
        .collect::<Vec<_>>()
        .join("\n");
    Ok((
        TypeCategory::Union,
        format!("union {name} {{\n{fields}\n}}"),
    ))
}

fn function_declaration(signature: &syn::Signature) -> Result<String> {
    let mut arguments = Vec::new();
    for argument in &signature.inputs {
        match argument {
            syn::FnArg::Typed(argument) => {
                let mut ty = (*argument.ty).clone();
                normalize_type(&mut ty);
                arguments.push(compact_tokens(&ty));
            }
            syn::FnArg::Receiver(_) => bail!("unexpected receiver in FFI function"),
        }
    }
    let output = if let syn::ReturnType::Type(_, ty) = &signature.output {
        let mut ty = (**ty).clone();
        normalize_type(&mut ty);
        format!(" -> {}", compact_tokens(&ty))
    } else {
        String::new()
    };
    let arguments = if signature.variadic.is_some() {
        if arguments.is_empty() {
            "...".to_owned()
        } else {
            format!("{}, ...", arguments.join(", "))
        }
    } else {
        arguments.join(", ")
    };
    Ok(format!("fn {}({}){output};", signature.ident, arguments))
}

fn type_declaration(name: &str, bindings: &Bindings) -> Result<(TypeCategory, String)> {
    if name == "_STACK" {
        return Ok((
            TypeCategory::Alias,
            "type _STACK = OPENSSL_STACK;".to_owned(),
        ));
    }
    if let Some(record) = bindings.unions.get(name) {
        return union_declaration(name, record);
    }
    let mut ty = bindings
        .aliases
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow!("missing type {name} in generated bindings"))?;
    normalize_type(&mut ty);
    Ok((
        TypeCategory::Alias,
        format!("type {name} = {};", compact_tokens(&ty)),
    ))
}

fn constant_declaration(name: &str, ty: &Type, expression: &Expr) -> Result<String> {
    let mut ty = ty.clone();
    normalize_type(&mut ty);
    Ok(format!(
        "const {name}: {} = {};",
        compact_tokens(&ty),
        compact_tokens(expression)
    ))
}

fn render_declarations(groups: BTreeMap<Scope, Vec<String>>) -> String {
    let mut lines = Vec::new();
    for (scope, declarations) in groups {
        let mut seen = BTreeSet::new();
        for declaration in declarations {
            if !seen.insert(declaration.clone()) {
                continue;
            }
            lines.extend(scope_attributes(&scope));
            lines.push(format!("    {}", declaration.replace('\n', "\n    ")));
        }
    }
    lines.join("\n")
}

fn render_enums(groups: EnumGroups) -> Result<String> {
    let mut lines = Vec::new();
    for (scope, values) in groups {
        for (name, variants) in values {
            lines.extend(scope_attributes(&scope));
            lines.push(format!("    enum {name} {{"));
            for (variant, expression) in variants {
                let value = enum_value(&expression, &name)?;
                lines.push(format!("        {variant} = {value},"));
            }
            lines.push("    }".to_owned());
        }
    }
    Ok(lines.join("\n"))
}

fn enum_value(expression: &Expr, owner: &str) -> Result<String> {
    if let Expr::Call(call) = expression {
        if let Expr::Path(path) = &*call.func {
            if path.path.is_ident(owner) && call.args.len() == 1 {
                return Ok(compact_tokens(call.args.first().expect("one argument")));
            }
        }
    }
    Ok(compact_tokens(expression))
}

fn scope_attributes(scope: &Scope) -> Vec<String> {
    scope_condition(scope)
        .map(|condition| vec![format!("    #[cfg({condition})]")])
        .unwrap_or_default()
}

fn scope_condition(scope: &Scope) -> Option<String> {
    match (&scope.feature, scope.test) {
        (None, false) => None,
        (Some(feature), false) => Some(format!("feature = \"{feature}\"")),
        (None, true) => Some("test".to_owned()),
        (Some(feature), true) => Some(format!("all(test, feature = \"{feature}\")")),
    }
}

fn conditional_declaration(scope: &Scope, condition: &str, declaration: &str) -> String {
    let condition = scope_condition(scope)
        .map(|scope| format!("all({scope}, {condition})"))
        .unwrap_or_else(|| condition.to_owned());
    format!("#[cfg({condition})]\n{declaration}")
}

fn item_section(name: &str, body: String) -> String {
    format!("{name}! {{\n{body}\n}}\n")
}

fn normalize_type(ty: &mut Type) {
    struct Normalizer;
    impl syn::visit_mut::VisitMut for Normalizer {
        fn visit_angle_bracketed_generic_arguments_mut(
            &mut self,
            arguments: &mut syn::AngleBracketedGenericArguments,
        ) {
            syn::visit_mut::visit_angle_bracketed_generic_arguments_mut(self, arguments);
            if arguments.args.trailing_punct() {
                arguments.args.pop_punct();
            }
        }

        fn visit_type_bare_fn_mut(&mut self, function: &mut syn::TypeBareFn) {
            syn::visit_mut::visit_type_bare_fn_mut(self, function);
            for argument in &mut function.inputs {
                argument.name = None;
            }
            if function.inputs.trailing_punct() {
                function.inputs.pop_punct();
            }
        }

        fn visit_type_path_mut(&mut self, path: &mut syn::TypePath) {
            syn::visit_mut::visit_type_path_mut(self, path);
            let Some(last) = path.path.segments.last().cloned() else {
                return;
            };
            let raw = path
                .path
                .segments
                .iter()
                .any(|segment| segment.ident == "raw");
            let option = last.ident == "Option"
                && path
                    .path
                    .segments
                    .iter()
                    .any(|segment| segment.ident == "option");
            if raw || option {
                path.qself = None;
                path.path.leading_colon = None;
                path.path.segments.clear();
                path.path.segments.push(last);
            }
        }

        fn visit_expr_lit_mut(&mut self, expression: &mut syn::ExprLit) {
            if let syn::Lit::Int(value) = &expression.lit {
                if !value.suffix().is_empty() {
                    if let Ok(replacement) = syn::parse_str::<syn::LitInt>(value.base10_digits()) {
                        expression.lit = syn::Lit::Int(replacement);
                    }
                }
            }
        }
    }
    syn::visit_mut::VisitMut::visit_type_mut(&mut Normalizer, ty);
}

fn compact_tokens<T: ToTokens>(value: &T) -> String {
    let value = value.to_token_stream().to_string();
    value
        .replace(" :: ", "::")
        .replace(" < ", "<")
        .replace(" > ", ">")
        .replace(" >", ">")
        .replace(" ,", ",")
        .replace(" ;", ";")
        .replace("( ", "(")
        .replace(" )", ")")
        .replace("[ ", "[")
        .replace(" ]", "]")
        .replace("* const ", "*const ")
        .replace("* mut ", "*mut ")
        .replace("fn (", "fn(")
        .replace(" (", "(")
        .replace(" : ", ": ")
        .replace("- ", "-")
        .replace(",>", ">")
        .replace(",)", ")")
}

#[derive(Deserialize)]
struct CargoMessage {
    reason: String,
    #[serde(default)]
    package_id: String,
    out_dir: Option<PathBuf>,
}

fn find_bindings(root: &Path) -> Result<Vec<(Scope, PathBuf)>> {
    let output = Command::new("cargo")
        .args([
            "build",
            "-p",
            "boring-sys",
            "--features",
            "rpk,underscore-wildcards",
            "--message-format=json-render-diagnostics",
        ])
        .current_dir(root)
        .output()
        .context("could not run cargo build for FFI item bindings")?;
    let stdout = String::from_utf8(output.stdout)?;
    let path = stdout.lines().find_map(|line| {
        let message = serde_json::from_str::<CargoMessage>(line).ok()?;
        (message.reason == "build-script-executed" && message.package_id.contains("boring-sys"))
            .then(|| {
                message
                    .out_dir
                    .map(|directory| directory.join("bindings.rs"))
            })
            .flatten()
    });
    let Some(path) = path.filter(|path| path.exists()) else {
        bail!(
            "cargo did not report boring-sys bindings (exit status {}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    };
    Ok(vec![(Scope::default(), path)])
}

fn find_include_path(bindings: &Path) -> Result<PathBuf> {
    let out = bindings
        .parent()
        .ok_or_else(|| anyhow!("bindings path has no parent"))?;
    let include = out.join("boringssl/include");
    if !include.join("openssl/base.h").exists() {
        bail!("BoringSSL headers not found under {}", include.display());
    }
    Ok(include)
}

fn validate_api_version(config: &ItemsConfig, include: &Path) -> Result<()> {
    let base = fs::read_to_string(include.join("openssl/base.h"))?;
    let version = base
        .lines()
        .find_map(|line| line.strip_prefix("#define BORINGSSL_API_VERSION "))
        .ok_or_else(|| anyhow!("BORINGSSL_API_VERSION not found"))?
        .trim()
        .parse::<u32>()?;
    if version != config.expected_api_version {
        bail!(
            "expected BoringSSL API version {}, found {version}",
            config.expected_api_version
        );
    }
    Ok(())
}
