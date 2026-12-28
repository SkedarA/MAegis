import { marketLabel } from "./shared";

type Listing = { name: string; detail: string; url: string };
type Mark = { name: string; number: string; office: string; status: string; classes: number[] };
export type Evidence = {
  checked: string;
  businesses: Listing[] | null;
  apps: Listing[] | null;
  domains: {domain: string; status: string; evidence: string}[];
  marks: Mark[] | "credentials" | "manual" | "unavailable";
};

const offices: Record<string, [string, string]> = {
  RO: ["OSIM", "https://api.osim.ro:8443/tm-registry"],
  GB: ["UK IPO", "https://www.gov.uk/search-for-trademark"],
  US: ["USPTO", "https://tmsearch.uspto.gov/"],
  AU: ["IP Australia", "https://search.ipaustralia.gov.au/trademarks/search/quick"],
  DE: ["DPMA", "https://register.dpma.de/DPMAregister/marke/einsteiger"],
  FR: ["INPI", "https://data.inpi.fr/"],
  BR: ["INPI Brazil", "https://busca.inpi.gov.br/pePI/"],
};

function Listings({ title, rows }: {title: string; rows: Listing[] | null}) {
  return <section><h5>{title}</h5>
    {!rows ? <p role="status">Source unavailable</p> : !rows.length ? <p>No matching listings returned</p> :
      rows.map(row => <a key={row.url} href={row.url} target="_blank" rel="noreferrer">
        {row.name} &#8599;<small>{row.detail}</small></a>)}
  </section>;
}

export function MarketEvidence({ data, market, name }: {data: Evidence; market: string; name: string}) {
  const office = offices[market];
  return <div className="market-evidence">
    <div className="market-caption"><strong>{name} / {marketLabel(market)}</strong>
      <small>Checked {new Date(data.checked).toLocaleString()}</small></div>
    <div className="market-panels">
      <section>
        <h4>Domain registration</h4>
        {data.domains.map(row => <div className="market-domain" key={row.domain}>
          <div><b>{row.domain}</b><small>{row.evidence}</small></div>
          <span data-state={row.status}>{row.status}</span>
          <a target="_blank" rel="noreferrer" href={row.domain.endsWith(".ro")
            ? "https://forms.rotld.ro/whois/?lang=en&fqdn=" + encodeURIComponent(row.domain)
            : "https://lookup.icann.org/en/lookup?name=" + encodeURIComponent(row.domain)}>
            {row.domain.endsWith(".ro") ? "RoTLD" : "ICANN"} &#8599;</a>
        </div>)}
        <p>Confirm with the registry or registrar. Reserved names and eligibility rules can prevent registration. Missing DNS alone is inconclusive.</p>
      </section>
      <section>
        <h4>Additional trademark registers</h4>
        {typeof data.marks === "string" ? <p><b>Check additional registers manually. </b>
          {data.marks === "credentials" ? "TMview API credentials are not configured." :
            data.marks === "manual" ? "This market is outside the automated EU search." : "TMview did not return a usable response."}</p>
          : <><p>TMview / EU and participating EU national offices, up to 20 results.</p>
            {!data.marks.length && <p>No matching records returned.</p>}
            {data.marks.map(mark => <div className="market-mark" key={mark.office + mark.number}>
              <b>{mark.name}</b> {mark.status}
              <small>{mark.office} {mark.number} / Classes {mark.classes.join(", ") || "unlisted"}</small></div>)}</>}
        <p>Search for <b>{name}</b> and similar spellings. Check territory, status and goods or services before deciding.</p>
        <div className="market-registers">
          {office && <a href={office[1]} target="_blank" rel="noreferrer">{office[0]} &#8599;</a>}
          <a href="https://www.tmdn.org/tmview/#/tmview" target="_blank" rel="noreferrer">TMview &#8599;</a>
          <a href="https://branddb.wipo.int/" target="_blank" rel="noreferrer">WIPO &#8599;</a>
          <a href="https://www.wipo.int/directory/en/urls.jsp" target="_blank" rel="noreferrer">IP offices &#8599;</a>
        </div>
        <p>A search cannot establish trademark clearance.</p>
      </section>
    </div>
    <h4>Evidence of name use</h4>
    <p>GLEIF covers entities with legal identifiers. Store listings can include third parties. Neither source covers all businesses.</p>
    <div className="market-panels">
      <Listings title="GLEIF / Legal address" rows={data.businesses} />
      <Listings title={"App Store / " + (market === "GLOBAL" ? "US sample" : marketLabel(market))} rows={data.apps} />
    </div>
  </div>;
}
