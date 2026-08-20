from pathlib import Path
from app.models.llm_output_schema import ReportSchema
from langchain_core.prompts import ChatPromptTemplate, SystemMessagePromptTemplate, HumanMessagePromptTemplate
from langchain_openai import ChatOpenAI
from app.config import settings

llm = ChatOpenAI(model="gpt-4o-mini", temperature=0, api_key=settings.OPENAI_API_KEY)

structured_llm = llm.with_structured_output(ReportSchema)


def generate_structured_risk_report(vendor_data: dict) -> ReportSchema:
    prompt_path = Path("app/prompts/report.j2")
    with open(prompt_path, "r") as f:
        jinja_template_str = f.read()

    prompts = ChatPromptTemplate.from_messages([
        SystemMessagePromptTemplate.from_template(
            "You are an expert Cybersecurity Risk Analyst. Analyze the vendor data and extract a detailed risk report matching the exact schema."
        ),
        HumanMessagePromptTemplate.from_template(
            jinja_template_str,
            template_format="jinja2"
        )
    ])

    chain = prompts | structured_llm

    report = chain.invoke({
        "vendor_name": vendor_data.get("vendor_name"),
        "vendor_id": vendor_data.get("vendor_id"),
        "data": vendor_data.get("data", {})
    })

    return report