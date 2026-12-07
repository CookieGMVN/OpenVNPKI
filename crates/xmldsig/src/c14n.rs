//! Inclusive Canonical XML 1.0 without comments
//! (<http://www.w3.org/TR/2001/REC-xml-c14n-20010315>) for one element and
//! its descendants, as XML-DSig computes it for a same-document reference
//! (`URI="#id"`).

use std::collections::BTreeMap;

use roxmltree::{Node, NodeType};

/// Namespace declarations in effect on the output, by prefix (`""` is the
/// default namespace). Ordered as C14N orders them: default first, then by
/// prefix.
type Rendered<'a> = BTreeMap<&'a str, &'a str>;

/// Canonical form of `element` and everything inside it. The element gets
/// every namespace declaration in scope, as its ancestors are not output.
/// Inherited `xml:` attributes are not added: callers refuse documents
/// that would need them (see the profile).
pub fn canonicalize(element: Node<'_, '_>) -> String {
    let mut out = String::new();
    write_element(element, &Rendered::new(), &mut out);
    out
}

fn write_element<'a>(el: Node<'a, '_>, parent: &Rendered<'a>, out: &mut String) {
    let src = el.document().input_text();
    let qname = element_qname(el, src);

    let mut in_scope = Rendered::new();
    for ns in el.namespaces() {
        in_scope.insert(ns.name().unwrap_or(""), ns.uri());
    }
    let own_default = in_scope.get("").copied().unwrap_or("");
    in_scope.remove("");

    let mut decls = Rendered::new();
    let parent_default = parent.get("").copied().unwrap_or("");
    if own_default != parent_default {
        decls.insert("", own_default);
    }
    for (prefix, uri) in &in_scope {
        if parent.get(prefix) != Some(uri) {
            decls.insert(prefix, uri);
        }
    }

    out.push('<');
    out.push_str(qname);
    for (prefix, uri) in &decls {
        if prefix.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(prefix);
            out.push_str("=\"");
        }
        escape_attr(uri, out);
        out.push('"');
    }
    let mut attrs: Vec<_> = el
        .attributes()
        .map(|a| {
            (
                a.namespace().unwrap_or(""),
                a.name(),
                &src[a.range_qname()],
                a.value(),
            )
        })
        .collect();
    attrs.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    for (_, _, name, value) in attrs {
        out.push(' ');
        out.push_str(name);
        out.push_str("=\"");
        escape_attr(value, out);
        out.push('"');
    }
    out.push('>');

    let mut rendered = parent.clone();
    rendered.extend(decls);
    for child in el.children() {
        match child.node_type() {
            NodeType::Element => write_element(child, &rendered, out),
            NodeType::Text => escape_text(child.text().unwrap_or(""), out),
            NodeType::PI => {
                if let Some(pi) = child.pi() {
                    out.push_str("<?");
                    out.push_str(pi.target);
                    if let Some(v) = pi.value.filter(|v| !v.is_empty()) {
                        out.push(' ');
                        out.push_str(v);
                    }
                    out.push_str("?>");
                }
            }
            NodeType::Comment | NodeType::Root => {}
        }
    }
    out.push_str("</");
    out.push_str(qname);
    out.push('>');
}

/// The element's name as written in the source, prefix included.
fn element_qname<'i>(el: Node<'_, 'i>, src: &'i str) -> &'i str {
    let tag = &src[el.range().start + 1..];
    let end = tag
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .unwrap_or(tag.len());
    &tag[..end]
}

fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expected values were produced by libxml2 (lxml 6.2.1,
    /// `etree.tostring(el, method="c14n", with_comments=False)`).
    fn check(src: &str, tag: &str, expected: &str) {
        let doc = roxmltree::Document::parse(src).unwrap();
        let el = doc
            .descendants()
            .find(|n| n.tag_name().name() == tag)
            .unwrap();
        assert_eq!(canonicalize(el), expected);
    }

    #[test]
    fn inherits_namespaces_and_sorts() {
        check(
            "<a xmlns='u:d' xmlns:p='u:p' xmlns:z='u:z'><p:b q='1&#9;x&#10;y\tz' a:x='2' xmlns:a='u:a' b='0' c:y='3' xmlns:c='u:0'><c><![CDATA[x<y]]>&amp;t\r\nu&gt;&#13;</c><d xmlns=''/><e/></p:b>tail</a>",
            "b",
            "<p:b xmlns=\"u:d\" xmlns:a=\"u:a\" xmlns:c=\"u:0\" xmlns:p=\"u:p\" xmlns:z=\"u:z\" b=\"0\" q=\"1&#x9;x&#xA;y z\" c:y=\"3\" a:x=\"2\"><c>x&lt;y&amp;t\nu&gt;&#xD;</c><d xmlns=\"\"></d><e></e></p:b>",
        );
    }

    #[test]
    fn drops_superfluous_declarations() {
        check(
            "<r xmlns:p='u:p'><s xmlns:p='u:p' xmlns:q='u:q'><p:t xmlns:p='u:p'><u xmlns:q='u:q2' xmlns='u:d'><v xmlns='u:d'/></u></p:t></s></r>",
            "s",
            "<s xmlns:p=\"u:p\" xmlns:q=\"u:q\"><p:t><u xmlns=\"u:d\" xmlns:q=\"u:q2\"><v></v></u></p:t></s>",
        );
    }

    #[test]
    fn escapes_attribute_values() {
        check(
            "<r><s a='&quot;&lt;&gt;&amp;&#13;' b=\"it's\"/></r>",
            "s",
            "<s a=\"&quot;&lt;>&amp;&#xD;\" b=\"it's\"></s>",
        );
    }

    #[test]
    fn keeps_processing_instructions_and_drops_comments() {
        check(
            "<r><s><!-- note --><?app do this?>x<!--x--></s></r>",
            "s",
            "<s><?app do this?>x</s>",
        );
    }

    #[test]
    fn root_apex_and_utf8_text() {
        check(
            "<HDon><DLHDon Id='data'><Ten>CÔNG TY TNHH Á Đông</Ten><Tien>12540000</Tien></DLHDon></HDon>",
            "HDon",
            "<HDon><DLHDon Id=\"data\"><Ten>CÔNG TY TNHH Á Đông</Ten><Tien>12540000</Tien></DLHDon></HDon>",
        );
    }

    #[test]
    fn default_namespace_undeclared_below_apex() {
        check(
            "<r xmlns='u:d'><s><t xmlns=''><w/></t></s></r>",
            "s",
            "<s xmlns=\"u:d\"><t xmlns=\"\"><w></w></t></s>",
        );
    }
}
