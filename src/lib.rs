use pyo3::prelude::*;
use pyo3::exceptions::PyRuntimeError;
use serde::Deserialize;
use serde_json::Value;
use tokio_postgres::{NoTls};
use chrono::{DateTime, NaiveDateTime, Utc};
use std::error::Error;
use std::collections::HashMap;

type BoxedError = Box<dyn Error + Send + Sync>;


#[derive(Deserialize, Debug)]
struct NvdApiResponse {
    vulnerabilities: Vec<VulnerabilityItem>,
}

#[derive(Deserialize, Debug)]
struct VulnerabilityItem {
    cve: Cve,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    source_identifier: String,
    published: String,
    last_modified: String,
    vuln_status: String,
    #[serde(default)] 
    cve_tags: Vec<Value>,
    descriptions: Vec<Description>,
    metrics: Metrics,
    weaknesses: Option<Vec<Weakness>>,
    cisa_exploit_add: Option<String>,
    cisa_action_due: Option<String>,
    cisa_required_action: Option<String>,
    cisa_vulnerability_name: Option<String>,
    configurations: Option<Vec<Value>>,
    references: Option<Vec<Value>>,
}

#[derive(Deserialize, Debug)]
struct Description {
    lang: String,
    value: String,
}

#[derive(Deserialize, Debug)]
struct Metrics {
    #[serde(rename = "cvssMetricV40")]
    cvss_metric_v40: Option<Vec<CvssMetricV40>>,
    #[serde(rename = "cvssMetricV31")]
    cvss_metric_v31: Option<Vec<CvssMetricV31>>,
    #[serde(rename = "cvssMetricV30")]
    cvss_metric_v30: Option<Vec<CvssMetricV30>>,
    #[serde(rename = "cvssMetricV2")]
    cvss_metric_v2: Option<Vec<CvssMetricV2>>,
}

#[derive(Deserialize, Debug)]
struct CvssMetricV40 {
    source: String,
    #[serde(rename = "type")]
    metric_type: String,
    #[serde(rename = "cvssData")]
    cvss_data: CvssDataV4,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct CvssDataV4 {
    version: String,
    vector_string: String,
    base_score: f64,
    base_severity: String,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

#[derive(Deserialize, Debug)]
struct CvssMetricV31 {
    source: String,
    #[serde(rename = "type")]
    metric_type: String,
    #[serde(rename = "cvssData")]
    cvss_data: CvssDataV3,
    exploitability_score: Option<f64>,
    impact_score: Option<f64>,
}

#[derive(Deserialize, Debug)]
struct CvssMetricV30 {
    source: String,
    #[serde(rename = "type")]
    metric_type: String,
    #[serde(rename = "cvssData")]
    cvss_data: CvssDataV3,
    exploitability_score: Option<f64>,
    impact_score: Option<f64>,
}


#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct CvssDataV3 {
    version: String,
    vector_string: String,
    base_score: f64,
    base_severity: String,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

#[derive(Deserialize, Debug)]
struct CvssMetricV2 {
    source: String,
    #[serde(rename = "type")]
    metric_type: String,
    #[serde(rename = "cvssData")]
    cvss_data: CvssDataV2,
    base_severity: Option<String>,
    exploitability_score: Option<f64>,
    impact_score: Option<f64>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct CvssDataV2 {
    version: String,
    vector_string: String,
    base_score: f64,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

#[derive(Deserialize, Debug)]
struct Weakness {
    source: String,
    #[serde(rename = "type")]
    weakness_type: String,
    description: Vec<WeaknessDescription>,
}

#[derive(Deserialize, Debug)]
struct WeaknessDescription {
    lang: String,
    value: String,
}


async fn get_cve_data(cve_id: &str, db_conn_str: &str) -> Result<(), BoxedError> {
    let url = format!("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}", cve_id);
    let client = reqwest::Client::new();
    let resp = client.get(&url).header("User-Agent", "rust-cve-app/0.1.0").send().await?;

    let body_text = resp.text().await?;

    let nvd_data: NvdApiResponse = serde_json::from_str(&body_text).map_err(|e| {
        let error_message = format!(
            "Failed to decode NVD API response. Error: '{}'.\nReceived body: {}",
            e, body_text
        );
        Box::new(std::io::Error::new(std::io::ErrorKind::Other, error_message)) as BoxedError
    })?;


    let vulnerability = nvd_data.vulnerabilities.into_iter().next().ok_or("No vulnerability found for the given CVE ID")?;
    let cve_data = vulnerability.cve;
    
    let published_naive = NaiveDateTime::parse_from_str(&cve_data.published, "%Y-%m-%dT%H:%M:%S%.f")?;
    let last_modified_naive = NaiveDateTime::parse_from_str(&cve_data.last_modified, "%Y-%m-%dT%H:%M:%S%.f")?;

    let published_dt: DateTime<Utc> = DateTime::from_naive_utc_and_offset(published_naive, Utc);
    let last_modified_dt: DateTime<Utc> = DateTime::from_naive_utc_and_offset(last_modified_naive, Utc);


    let (mut client, connection) = tokio_postgres::connect(db_conn_str, NoTls).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            eprintln!("connection error: {}", e);
        }
    });

    client.batch_execute("
        CREATE TABLE IF NOT EXISTS cves (
            id SERIAL PRIMARY KEY,
            cve_id TEXT UNIQUE NOT NULL,
            source_identifier TEXT,
            published TIMESTAMP WITH TIME ZONE,
            last_modified TIMESTAMP WITH TIME ZONE,
            vuln_status TEXT
        );
        CREATE TABLE IF NOT EXISTS cve_descriptions (
            id SERIAL PRIMARY KEY,
            cve_id_ref TEXT REFERENCES cves(cve_id) ON DELETE CASCADE,
            lang TEXT,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS cve_weaknesses (
            id SERIAL PRIMARY KEY,
            cve_id_ref TEXT REFERENCES cves(cve_id) ON DELETE CASCADE,
            source TEXT,
            weakness_type TEXT,
            description TEXT,
            lang TEXT
        );
        CREATE TABLE IF NOT EXISTS cvss_metrics (
            id SERIAL PRIMARY KEY,
            cve_id_ref TEXT REFERENCES cves(cve_id) ON DELETE CASCADE,
            version TEXT NOT NULL,
            source TEXT,
            metric_type TEXT,
            vector_string TEXT,
            base_score REAL,
            base_severity TEXT,
            exploitability_score REAL,
            impact_score REAL
        );
    ").await?;

    let transaction = client.transaction().await?;

    transaction.execute(
        "INSERT INTO cves (cve_id, source_identifier, published, last_modified, vuln_status) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (cve_id) DO UPDATE SET source_identifier = EXCLUDED.source_identifier, published = EXCLUDED.published, last_modified = EXCLUDED.last_modified, vuln_status = EXCLUDED.vuln_status",
        &[&cve_data.id, &cve_data.source_identifier, &published_dt, &last_modified_dt, &cve_data.vuln_status],
    ).await?;

    transaction.execute("DELETE FROM cve_descriptions WHERE cve_id_ref = $1", &[&cve_data.id]).await?;
    transaction.execute("DELETE FROM cve_weaknesses WHERE cve_id_ref = $1", &[&cve_data.id]).await?;
    transaction.execute("DELETE FROM cvss_metrics WHERE cve_id_ref = $1", &[&cve_data.id]).await?;

    for desc in cve_data.descriptions {
        transaction.execute(
            "INSERT INTO cve_descriptions (cve_id_ref, lang, value) VALUES ($1, $2, $3)",
            &[&cve_data.id, &desc.lang, &desc.value],
        ).await?;
    }

    if let Some(weaknesses) = cve_data.weaknesses {
        for weakness in weaknesses {
            if let Some(desc) = weakness.description.into_iter().next() {
                transaction.execute(
                    "INSERT INTO cve_weaknesses (cve_id_ref, source, weakness_type, description, lang) VALUES ($1, $2, $3, $4, $5)",
                    &[&cve_data.id, &weakness.source, &weakness.weakness_type, &desc.value, &desc.lang],
                ).await?;
            }
        }
    }

    if let Some(metrics) = cve_data.metrics.cvss_metric_v40 {
        for metric in metrics {
            let score = metric.cvss_data.base_score as f32;
            transaction.execute(
                "INSERT INTO cvss_metrics (cve_id_ref, version, source, metric_type, vector_string, base_score, base_severity) VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[&cve_data.id, &metric.cvss_data.version, &metric.source, &metric.metric_type, &metric.cvss_data.vector_string, &score, &metric.cvss_data.base_severity],
            ).await?;
        }
    }
    if let Some(metrics) = cve_data.metrics.cvss_metric_v31 {
        for metric in metrics {
            let score = metric.cvss_data.base_score as f32;
            let es = metric.exploitability_score.map(|s| s as f32);
            let is = metric.impact_score.map(|s| s as f32);
            transaction.execute(
                "INSERT INTO cvss_metrics (cve_id_ref, version, source, metric_type, vector_string, base_score, base_severity, exploitability_score, impact_score) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                &[&cve_data.id, &metric.cvss_data.version, &metric.source, &metric.metric_type, &metric.cvss_data.vector_string, &score, &metric.cvss_data.base_severity, &es, &is],
            ).await?;
        }
    }
    if let Some(metrics) = cve_data.metrics.cvss_metric_v30 {
        for metric in metrics {
            let score = metric.cvss_data.base_score as f32;
            let es = metric.exploitability_score.map(|s| s as f32);
            let is = metric.impact_score.map(|s| s as f32);
            transaction.execute(
                "INSERT INTO cvss_metrics (cve_id_ref, version, source, metric_type, vector_string, base_score, base_severity, exploitability_score, impact_score) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                &[&cve_data.id, &metric.cvss_data.version, &metric.source, &metric.metric_type, &metric.cvss_data.vector_string, &score, &metric.cvss_data.base_severity, &es, &is],
            ).await?;
        }
    }
    if let Some(metrics) = cve_data.metrics.cvss_metric_v2 {
        for metric in metrics {
            let score = metric.cvss_data.base_score as f32;
            let es = metric.exploitability_score.map(|s| s as f32);
            let is = metric.impact_score.map(|s| s as f32);
            transaction.execute(
                "INSERT INTO cvss_metrics (cve_id_ref, version, source, metric_type, vector_string, base_score, base_severity, exploitability_score, impact_score) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                &[&cve_data.id, &metric.cvss_data.version, &metric.source, &metric.metric_type, &metric.cvss_data.vector_string, &score, &metric.base_severity, &es, &is],
            ).await?;
        }
    }

    transaction.commit().await?;

    Ok(())
}



#[pyfunction]
fn fetch_and_store_cve(_py: Python, cve_id: String, db_conn_str: String) -> PyResult<()> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| PyRuntimeError::new_err(format!("Failed to create Tokio runtime: {}", e)))?;

    rt.block_on(async {
        get_cve_data(&cve_id, &db_conn_str).await
    }).map_err(|e| PyRuntimeError::new_err(format!("Error processing CVE: {}", e)))?;

    Ok(())
}

#[pymodule]
fn nvd_cve_fetcher<'py>(_py: Python<'py>, m: &Bound<'py, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(fetch_and_store_cve, m)?)?;
    Ok(())
}
