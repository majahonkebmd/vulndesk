"""Render the committed Markdown report to PDF (requires reportlab and matplotlib).
Run using a separate document environment, not the application requirements.
"""
from pathlib import Path
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, A3, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import (BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer,
    Table, TableStyle, PageBreak, NextPageTemplate, Image, Preformatted)
from reportlab.lib.utils import ImageReader

ROOT=Path(__file__).resolve().parents[1]
REPORT=ROOT/"docs/report"
NAVY=colors.HexColor("#193247")
TEAL=colors.HexColor("#166875")
GRAY=colors.HexColor("#536373")
PALE=colors.HexColor("#EDF3F5")
MARGIN=43
W=A4[0]-2*MARGIN

def chart():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    fig,ax=plt.subplots(figsize=(8,2.25),dpi=170)
    names=["Range-heavy synthetic","Public M4 catalog"]
    values=[100*18.260/27.159,100*1.181/1.338]
    ax.barh(names,[100,100],color="#D8E3E8",height=.48,label="Baseline = 100%")
    ax.barh(names,values,color="#166875",height=.48,label="Indexed")
    for i,(v,label) in enumerate(zip(values,["27.159 → 18.260 ms","1.338 → 1.181 ms"])):
        ax.text(v-1.6,i,f"{v:.1f}%",ha="right",va="center",color="white",weight="bold",fontsize=9)
        ax.text(103,i,label,ha="left",va="center",fontsize=9,color="#193247")
    ax.set_xlim(0,145);ax.set_xticks([0,25,50,75,100]);ax.set_xticklabels(["0%","25%","50%","75%","100%"])
    ax.invert_yaxis();ax.set_xlabel("Median elapsed time relative to baseline (lower is better)",fontsize=9)
    ax.spines[["top","right","left"]].set_visible(False);ax.spines["bottom"].set_color("#A5B3B9")
    ax.tick_params(axis="both",length=0,labelsize=9)
    ax.legend(loc="upper right",frameon=False,fontsize=8,ncol=1,bbox_to_anchor=(1.0,1.25))
    fig.tight_layout(pad=0.8)
    fig.savefig(REPORT/"figures/matching-comparison.png",bbox_inches="tight",facecolor="white")
    plt.close(fig)

styles={
"cover":ParagraphStyle("Cover",fontName="Helvetica-Bold",fontSize=40,leading=44,textColor=NAVY,spaceBefore=35,spaceAfter=10),
"subtitle":ParagraphStyle("Subtitle",fontName="Helvetica",fontSize=20,leading=25,textColor=TEAL,spaceAfter=22),
"h1":ParagraphStyle("H1",fontName="Helvetica-Bold",fontSize=20,leading=24,textColor=NAVY,spaceAfter=13),
"h2":ParagraphStyle("H2",fontName="Helvetica-Bold",fontSize=12,leading=15,textColor=TEAL,spaceBefore=8,spaceAfter=5,keepWithNext=True),
"body":ParagraphStyle("Body",fontName="Helvetica",fontSize=10.8,leading=14.9,textColor=NAVY,spaceAfter=7),
"bullet":ParagraphStyle("Bullet",fontName="Helvetica",fontSize=10.8,leading=14.7,textColor=NAVY,spaceAfter=4,leftIndent=12,firstLineIndent=-9),
"table":ParagraphStyle("Table",fontName="Helvetica",fontSize=9.25,leading=11.8,textColor=NAVY),
"th":ParagraphStyle("TH",fontName="Helvetica-Bold",fontSize=9.25,leading=11.8,textColor=colors.white),
"caption":ParagraphStyle("Caption",fontName="Helvetica-Oblique",fontSize=9,leading=11.5,textColor=GRAY,spaceBefore=5,spaceAfter=8),
"code":ParagraphStyle("Code",fontName="Courier",fontSize=8.5,leading=11,textColor=NAVY,leftIndent=7,spaceBefore=5,spaceAfter=9),
}

def inline(s):
    s=escape(s)
    s=re.sub(r"\*\*(.*?)\*\*",r"<b>\1</b>",s)
    s=re.sub(r"`([^`]+)`",r"<font name='Courier'>\1</font>",s)
    return s

def table(lines,width):
    cells=[[x.strip() for x in line.strip().strip("|").split("|")] for line in lines]
    header=cells[0]
    rows=[cells[0]]+[r for r in cells[1:] if not all(re.fullmatch(r"[: -]+",x) for x in r)]
    n=len(header)
    if n==2: weights=[.34,.66]
    elif n==3: weights=[.24,.25,.51] if header[0].startswith("Relation") else [.22,.36,.42]
    elif n==4: weights=[.28,.24,.24,.24]
    elif n==6: weights=[.19,.16,.16,.16,.16,.17]
    else: weights=[1/n]*n
    # More even widths for numerical tables; explicit high-density header words wrap.
    data=[[Paragraph(inline(x),styles["th" if i==0 else "table"]) for x in r] for i,r in enumerate(rows)]
    t=Table(data,colWidths=[width*w for w in weights],repeatRows=1,hAlign="LEFT")
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),TEAL),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,PALE]),
        ("VALIGN",(0,0),(-1,-1),"TOP"),("LEFTPADDING",(0,0),(-1,-1),6),
        ("RIGHTPADDING",(0,0),(-1,-1),6),("TOPPADDING",(0,0),(-1,-1),4),
        ("BOTTOMPADDING",(0,0),(-1,-1),4),("LINEBELOW",(0,-1),(-1,-1),.4,colors.HexColor("#B8C6CE"))]))
    return t

def header_footer(c,doc):
    pw,ph=c._pagesize
    c.setStrokeColor(TEAL);c.setLineWidth(.85);c.line(MARGIN,ph-32,pw-MARGIN,ph-32)
    c.setFont("Helvetica-Bold",8);c.setFillColor(NAVY);c.drawString(MARGIN,ph-24,"VULNDESK  /  DATABASE SYSTEMS")
    c.setFont("Helvetica",8);c.setFillColor(GRAY);c.drawRightString(pw-MARGIN,ph-24,"FINAL REPORT  ·  NDHU")
    c.setStrokeColor(colors.HexColor("#CBD5DA"));c.line(MARGIN,33,pw-MARGIN,33)
    c.setFont("Helvetica",8);c.drawString(MARGIN,21,"Dlamini Majahonke Banele  |  December 2026")
    c.drawRightString(pw-MARGIN,21,f"{doc.page}")

def build():
    chart()
    doc=BaseDocTemplate(str(REPORT/"VulnDesk_Final_Report.pdf"),title="VulnDesk — Database Systems Final Report",
        author="Dlamini Majahonke Banele",pagesize=A4,leftMargin=MARGIN,rightMargin=MARGIN,topMargin=50,bottomMargin=45)
    for name,size in [("normal",A4),("wide",landscape(A3))]:
        w,h=size
        frame=Frame(MARGIN,45,w-2*MARGIN,h-95,leftPadding=0,rightPadding=0,topPadding=0,bottomPadding=0)
        doc.addPageTemplates(PageTemplate(id=name,frames=frame,onPage=header_footer,pagesize=size))
    lines=(REPORT/"final_report.md").read_text(encoding="utf-8").splitlines()
    story=[];i=0;cover=True;wide=False
    while i<len(lines):
        line=lines[i].strip()
        if not line:i+=1;continue
        if line=="<!-- pagebreak -->":
            story.append(PageBreak());cover=False;i+=1;continue
        if line=="<!-- erpage -->":
            story += [NextPageTemplate("wide"),PageBreak()];wide=True;cover=False;i+=1;continue
        if line.startswith("```"):
            i+=1; code=[]
            while not lines[i].startswith("```"):code.append(lines[i]);i+=1
            story.append(Preformatted("\n".join(code),styles["code"]));i+=1;continue
        if line.startswith("|"):
            rows=[]
            while i<len(lines) and lines[i].strip().startswith("|"):rows.append(lines[i]);i+=1
            story += [table(rows,W),Spacer(1,7)];continue
        if line.startswith("!["):
            match=re.fullmatch(r"!\[(.*?)\]\((.*?)\)",line);caption,path=match.groups()
            p=REPORT/path; iw,ih=ImageReader(str(p)).getSize()
            max_w=landscape(A3)[0]-2*MARGIN if wide else W
            max_h=landscape(A3)[1]-175 if wide else (590 if "desktop" in path else 186)
            factor=min(max_w/iw,max_h/ih)
            story += [Image(str(p),width=iw*factor,height=ih*factor,hAlign="CENTER"),
                      Paragraph(inline(caption),styles["caption"])]
        elif line.startswith("# "):
            story.append(Paragraph(inline(line[2:]),styles["cover" if cover else "h1"]))
        elif line.startswith("## "):
            story.append(Paragraph(inline(line[3:]),styles["subtitle" if cover else "h2"]))
        elif line.startswith("### "):
            story.append(Paragraph(inline(line[4:]),styles["h2"]))
        elif line.startswith("- "):
            story.append(Paragraph("• "+inline(line[2:]),styles["bullet"]))
        else:
            story.append(Paragraph(inline(line),styles["body"]))
        i+=1
    doc.build(story)


if __name__=="__main__":
    build()
