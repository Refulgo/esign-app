package testutil

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Refulgo/esign-app/internal/pdfwrite"
	"github.com/Refulgo/esign-app/internal/xfa"
	"github.com/digitorus/pdf"
)

// A dynamic XFA form like the ANAF confirmation certSIGN prefills: one A4
// page laid out from the template, a "Please wait…" placeholder page in
// the PDF, two signature fields (the user's and the certificate
// authority's) and data for the user's part.

// XFAUserField and XFACAField are the form's signature fields, as Acrobat
// names them.
const (
	XFAUserField = "form1[0].body[0].User[0].Signature[0]"
	XFACAField   = "form1[0].body[0].CA[0].Signature[0]"
)

// XFATemplate is the form's template.
const XFATemplate = `<template xmlns="http://www.xfa.org/schema/xfa-template/3.0/"><?formServer defaultPDFRenderFormat acrobat9.1dynamic?>
<subform layout="tb" locale="ro_RO" name="form1">
 <pageSet><pageArea id="Page1" name="Page1"><contentArea h="284.3mm" w="197.3mm" x="0.25in" y="0.25in"/><medium long="297mm" short="210mm" stock="a4"/></pageArea></pageSet>
 <subform h="284.3mm" name="body" w="197.3mm">
  <draw h="10mm" name="title" w="150mm" x="40mm" y="5mm"><value><text>CONFIRMATION DOCUMENT</text></value><font size="16pt" typeface="Myriad Pro" weight="bold"/><para hAlign="center"/></draw>
  <subform h="100mm" name="User" w="197mm" y="20mm">
   <field access="readOnly" h="6.35mm" name="NAME" w="190mm"><ui><textEdit><border><edge/></border></textEdit></ui><font typeface="Myriad Pro"/><caption reserve="25mm"><font typeface="Myriad Pro" weight="bold"/><value><text>Name:</text></value></caption><border><edge/></border></field>
   <exclGroup name="CHOICE" y="10mm"><field h="6mm" name="YES" w="80mm"><ui><checkButton/></ui><items><text>1</text></items><caption placement="right" reserve="70mm"><value><text>with a national ID number</text></value></caption></field><field h="6mm" name="NO" w="80mm" y="7mm"><ui><checkButton/></ui><items><text>2</text></items><caption placement="right" reserve="70mm"><value><text>with a country and a birth date</text></value></caption></field></exclGroup>
   <field h="15.875mm" name="Signature" w="76.2mm" x="117.475mm" y="60mm"><ui><signature><border><edge/></border></signature></ui><caption placement="bottom" reserve="4.1421mm"><font size="9pt" typeface="Myriad Pro"/><para hAlign="center"/><value><text>Semnătură utilizator</text></value></caption><bind match="none"/><assist><toolTip>Semnătura digitală</toolTip></assist></field>
  </subform>
  <subform h="100mm" name="CA" w="197mm" y="150mm">
   <field h="6.35mm" name="NUMBER" w="190mm"><ui><textEdit><border><edge/></border></textEdit></ui><caption reserve="80mm"><value><text>Certificate number:</text></value></caption></field>
   <field h="19.05mm" name="Signature" w="76.2mm" x="117.475mm" y="60mm"><ui><signature><border><edge/></border></signature></ui><caption placement="bottom" reserve="5.1671mm"><value><text>Semnătură Autoritate de Certificare</text></value></caption><bind match="none"/></field>
  </subform>
 </subform>
</subform>
</template>`

// XFADatasets is the form's data with the user's name and the
// certificate number the authority fills in.
func XFADatasets(name, number string) string {
	return fmt.Sprintf(`<xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data><form1><body><User><NAME>%s</NAME><CHOICE>1</CHOICE></User><CA><NUMBER>%s</NUMBER></CA></body></form1></xfa:data></xfa:datasets>`, name, number)
}

// XFAFormPDF is the form, prefilled for "Ion Popescu" (a placeholder page
// and /NeedsRendering, as LiveCycle Designer writes dynamic forms).
func XFAFormPDF() []byte { return XFAFormPDFWith(XFATemplate, "") }

// XFAFormPDFWith is XFAFormPDF with another template and, unless config is
// empty, a config packet.
func XFAFormPDFWith(template, config string) []byte {
	return xfaFormPDF(template, XFADatasets("Ion Popescu", ""), config)
}

// xfaFormPDF is a dynamic XFA form with a placeholder page: template,
// datasets and (unless empty) config.
func xfaFormPDF(template, datasets, config string) []byte {
	content := "BT /F1 24 Tf 72 700 Td (Please wait...) Tj ET"
	stream := func(data string) string { return pdfwrite.FlateStream("", []byte(data)) }
	configPacket := ""
	if config != "" {
		configPacket = "(config) 11 0 R "
	}
	objects := []string{
		"<< /Type /Catalog /Pages 2 0 R /AcroForm 6 0 R /NeedsRendering true >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R /StructParents 0 >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		"<< /Fields [] /SigFlags 2 /XFA [(preamble) 7 0 R " + configPacket + "(template) 8 0 R (datasets) 9 0 R (postamble) 10 0 R] >>",
		stream(`<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/">`),
		stream(template),
		stream(datasets),
		stream(`</xdp:xdp>`),
	}
	if config != "" {
		objects = append(objects, stream(config))
	}
	return build(objects...)
}

// XFADynamicConfig is a config packet that marks a form dynamic, as
// Designer writes it.
const XFADynamicConfig = `<config xmlns="http://www.xfa.org/schema/xci/3.0/"><present><pdf><version>1.7</version></pdf><acrobat><acrobat7><dynamicRender>required</dynamicRender></acrobat7></acrobat></present></config>`

// FillXFAData fills the form's data in, as certSIGN's tools do: a new
// datasets stream the /XFA array points to.
func FillXFAData(t testing.TB, doc []byte, datasets string) []byte {
	return ReplaceXFAPacket(t, doc, "datasets", datasets)
}

// ReplaceXFAPacket points the /XFA array's packet name at a new stream
// holding data.
func ReplaceXFAPacket(t testing.TB, doc []byte, name, data string) []byte {
	return editXFAArray(t, doc, func(u *pdfwrite.Update, packets []xfaItem) []xfaItem {
		ref := pdfwrite.Ref(u.Add(pdfwrite.FlateStream("", []byte(data))))
		for i := range packets {
			if packets[i].name == name {
				packets[i].ref = ref
			}
		}
		return packets
	})
}

// InsertXFAPacket adds a packet name holding data to the /XFA array, at
// index at.
func InsertXFAPacket(t testing.TB, doc []byte, at int, name, data string) []byte {
	return editXFAArray(t, doc, func(u *pdfwrite.Update, packets []xfaItem) []xfaItem {
		return slices.Insert(packets, at, xfaItem{name, pdfwrite.Ref(u.Add(pdfwrite.FlateStream("", []byte(data))))})
	})
}

// xfaItem is an /XFA array entry: a packet's name and its reference.
type xfaItem struct{ name, ref string }

// editXFAArray rewrites the /XFA array's packets as edit says.
func editXFAArray(t testing.TB, doc []byte, edit func(u *pdfwrite.Update, packets []xfaItem) []xfaItem) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		af := u.Reader().Trailer().Key("Root").Key("AcroForm")
		var packets []xfaItem
		for _, p := range xfa.Streams(af.Key("XFA")) {
			packets = append(packets, xfaItem{p.Name, pdfwrite.Ref(p.Stream.GetPtr())})
		}
		var items []string
		for _, p := range edit(u, packets) {
			items = append(items, pdfwrite.Text(p.name)+" "+p.ref)
		}
		u.Set(af.GetPtr(), with(t, af, map[string]string{"XFA": "[" + strings.Join(items, " ") + "]"}))
	})
}

// EditXFATemplate writes the form's template again (in place) as template.
func EditXFATemplate(t testing.TB, doc []byte, template string) []byte {
	return update(t, doc, func(u *pdfwrite.Update) {
		for _, p := range xfa.Streams(u.Reader().Trailer().Key("Root").Key("AcroForm").Key("XFA")) {
			if p.Name == "template" {
				u.Set(p.Stream.GetPtr(), pdfwrite.FlateStream("", []byte(template)))
			}
		}
	})
}

// StaticXFAFormPDF is a static XFA form (the page is the form; no
// /NeedsRendering): AcroForm fields named as Acrobat names them, an unnamed
// subform as #subform[0], and the same fields in the template, with data
// for the name. Unbound has no data (bind none).
func StaticXFAFormPDF() []byte {
	const template = `<template xmlns="http://www.xfa.org/schema/xfa-template/3.0/">
<subform name="form1"><pageSet><pageArea name="Page1"><contentArea h="10in" w="8in" x="0.25in" y="0.25in"/><medium short="8.5in" long="11in"/></pageArea></pageSet>
 <subform h="10in" w="8in">
  <field name="Name" w="3in" h="0.3in"><ui><textEdit/></ui></field>
  <field name="Agree" w="0.3in" h="0.3in" y="1in"><ui><checkButton/></ui><items><integer>1</integer><integer>0</integer></items></field>
  <field name="Unbound" w="3in" h="0.3in" y="2in"><ui><textEdit/></ui><bind match="none"/></field>
 </subform>
</subform></template>`
	const datasets = `<xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data><form1><Name>Ana</Name><Agree>0</Agree></form1></xfa:data></xfa:datasets>`
	stream := func(data string) string { return pdfwrite.FlateStream("", []byte(data)) }
	mark := "<< /Type /XObject /Subtype /Form /BBox [0 0 14 14] /Length 0 >>\nstream\n\nendstream"
	return build(
		"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /DA (/Helv 0 Tf 0 g) /XFA [(preamble) 11 0 R (template) 12 0 R (datasets) 13 0 R (postamble) 14 0 R] >> >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Annots [8 0 R 9 0 R 10 0 R] >>",
		"<< /Length 0 >>\nstream\n\nendstream",
		mark,
		"<< /T (form1[0]) /Kids [7 0 R] >>",
		"<< /T (#subform[0]) /Parent 6 0 R /Kids [8 0 R 9 0 R 10 0 R] >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Name[0]) /Parent 7 0 R /V (Ana) /Rect [18 552 234 574] /P 3 0 R /F 4 /DA (/Helv 10 Tf 0 g) >>",
		"<< /Type /Annot /Subtype /Widget /FT /Btn /T (Agree[0]) /Parent 7 0 R /V /Off /AS /Off /Rect [18 480 40 502] /P 3 0 R /F 4 /AP << /N << /1 5 0 R /Off 5 0 R >> >> >>",
		"<< /Type /Annot /Subtype /Widget /FT /Tx /T (Unbound[0]) /Parent 7 0 R /Rect [18 408 234 430] /P 3 0 R /F 4 /DA (/Helv 10 Tf 0 g) >>",
		stream(`<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/">`),
		stream(template),
		stream(datasets),
		stream(`</xdp:xdp>`),
	)
}

// PageText is the text drawn on a document's first page, run together.
func PageText(t testing.TB, doc []byte) string {
	t.Helper()
	return PageTextOf(t, doc, 1)
}

// PageTextOf is the text drawn on a document's page n (from 1), run
// together.
func PageTextOf(t testing.TB, doc []byte, n int) string {
	t.Helper()
	rdr, err := pdf.NewReader(bytes.NewReader(doc), int64(len(doc)))
	if err != nil {
		t.Fatal(err)
	}
	if n > rdr.NumPage() {
		t.Fatalf("page %d of %d", n, rdr.NumPage())
	}
	var b strings.Builder
	for _, tx := range rdr.Page(n).Content().Text {
		b.WriteString(tx.S)
	}
	return b.String()
}

// A dynamic XFA form that flows over three pages: a first page (its
// pageArea used once, with a header of its own), then pages of another
// pageArea; a list of items, a section repeated for each item of its data,
// split across the first two pages; and a signature section that starts a
// page of its own.

// XFAPagesSignField is the multi-page form's signature field (on page 3).
const XFAPagesSignField = "form1[0].sign[0].Signature[0]"

// XFAPagesTemplate is the multi-page form's template: 30 mm items, eight
// to a 250 mm content area.
const XFAPagesTemplate = `<template xmlns="http://www.xfa.org/schema/xfa-template/3.0/"><?formServer defaultPDFRenderFormat acrobat9.1dynamic?>
<subform layout="tb" name="form1">
 <pageSet>
  <pageArea id="First" name="First"><occur max="1"/><contentArea h="250mm" w="180mm" x="15mm" y="30mm"/><medium long="297mm" short="210mm" stock="a4"/>
   <draw h="10mm" name="header" w="180mm" x="15mm" y="10mm"><value><text>FIRST PAGE HEADER</text></value></draw></pageArea>
  <pageArea id="Rest" name="Rest"><contentArea h="250mm" w="180mm" x="15mm" y="20mm"/><medium long="297mm" short="210mm" stock="a4"/></pageArea>
 </pageSet>
 <subform layout="tb" name="items">
  <subform h="30mm" name="item" w="180mm"><occur max="-1"/>
   <field h="8mm" name="TEXT" w="170mm"><ui><textEdit/></ui><border><edge/></border></field>
  </subform>
 </subform>
 <subform h="40mm" name="sign" w="180mm"><breakBefore targetType="pageArea" target="#Rest"/>
  <field h="20mm" name="Signature" w="76mm" y="10mm"><ui><signature/></ui><bind match="none"/></field>
 </subform>
</subform>
</template>`

// XFAPagesFormPDF is the multi-page form with n items in its data, "Item
// 1" to "Item n".
func XFAPagesFormPDF(n int) []byte {
	var items strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&items, "<item><TEXT>Item %d</TEXT></item>", i)
	}
	return xfaFormPDF(XFAPagesTemplate, `<xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data><form1><items>`+items.String()+`</items></form1></xfa:data></xfa:datasets>`, "")
}
