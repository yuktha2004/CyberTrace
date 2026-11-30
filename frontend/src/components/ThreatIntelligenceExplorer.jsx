
import {
  useCallback,
  useEffect,
  useState
} from "react";

import {
  Search,
  Filter,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  X,
  FileSearch,
  LoaderCircle,
  AlertTriangle,
  ShieldAlert,
  Download
} from "lucide-react";

import { API_URL } from "../config/api";
const PAGE_SIZE = 20;
const EXPORT_PAGE_SIZE = 100;

const COLORS = {
  background: "rgba(8, 20, 34, 0.72)",
  border: "rgba(100, 155, 185, 0.22)",
  text: "#e7f5ff",
  muted: "#94a9b8",
  cyan: "#38bdf8",
  red: "#fb7185",
  amber: "#fbbf24"
};

const inputStyle = {
  background: "rgba(7, 17, 29, 0.9)",
  color: COLORS.text,
  border: `1px solid ${COLORS.border}`,
  borderRadius: "8px",
  padding: "11px 12px",
  fontSize: "12px",
  outline: "none",
  minWidth: 0
};

const buttonStyle = {
  display: "inline-flex",
  alignItems: "center",
  justifyContent: "center",
  gap: "7px",
  background: "rgba(17, 39, 58, 0.85)",
  color: COLORS.text,
  border: `1px solid ${COLORS.border}`,
  borderRadius: "8px",
  padding: "10px 13px",
  fontSize: "12px",
  cursor: "pointer"
};

function formatDate(value) {
  if (!value) return "Not available";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "Not available";
  }

  return date.toLocaleString("en-IN", {
    dateStyle: "medium",
    timeStyle: "short"
  });
}

function formatLabel(value) {
  if (!value) return "Unknown";

  return String(value)
    .replaceAll("_", " ")
    .replace(/\b\w/g, letter => letter.toUpperCase());
}

function getStatusColor(status) {
  switch (String(status || "").toLowerCase()) {
    case "online":
      return COLORS.red;
    case "offline":
      return "#94a3b8";
    default:
      return COLORS.amber;
  }
}

function isSafeSourceLink(value) {
  return (
    typeof value === "string" &&
    /^https:\/\/urlhaus\.abuse\.ch\/url\/\d+\/?$/.test(value)
  );
}

/*
 * Escape CSV values and prevent spreadsheet formula injection.
 */
function csvCell(value) {
  const raw = value == null ? "" : String(value);

  const safe = /^[\s\u0000-\u001f]*[=+@-]/.test(raw)
    ? `'${raw}`
    : raw;

  return `"${safe.replaceAll('"', '""')}"`;
}

function DetailRow({ label, children }) {
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns:
          "minmax(110px, 150px) minmax(0, 1fr)",
        gap: "12px",
        padding: "12px 0",
        borderBottom:
          "1px solid rgba(100,155,185,0.12)"
      }}
    >
      <span
        style={{
          color: COLORS.muted,
          fontSize: "12px"
        }}
      >
        {label}
      </span>

      <div
        style={{
          color: COLORS.text,
          fontSize: "12px",
          overflowWrap: "anywhere",
          minWidth: 0
        }}
      >
        {children}
      </div>
    </div>
  );
}

export default function ThreatIntelligenceExplorer({ token }) {
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");

  const [statusFilter, setStatusFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [page, setPage] = useState(1);

  const [data, setData] = useState(null);

  const [filterOptions, setFilterOptions] = useState({
    statuses: [],
    threat_types: []
  });

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);

  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  const [selectedIndicator, setSelectedIndicator] =
    useState(null);

  const [detailsLoading, setDetailsLoading] =
    useState(false);

  const [detailsError, setDetailsError] = useState("");

  /*
   * Load available filter values.
   */
  const loadFilters = useCallback(async () => {
    if (!token) return;

    try {
      const response = await fetch(
        `${API_URL}/api/intelligence/filters`,
        {
          headers: {
            Authorization: `Bearer ${token}`
          },
          cache: "no-store"
        }
      );

      if (!response.ok) {
        throw new Error(
          `Filter request failed (${response.status})`
        );
      }

      const result = await response.json();

      setFilterOptions({
        statuses: Array.isArray(result.statuses)
          ? result.statuses
          : [],
        threat_types: Array.isArray(result.threat_types)
          ? result.threat_types
          : []
      });
    } catch (err) {
      console.error(
        "CyberTrace filter loading failed:",
        err
      );
    }
  }, [token]);

  useEffect(() => {
    loadFilters();
  }, [loadFilters, refreshKey]);

  /*
   * Load the current page of indicators.
   */
  useEffect(() => {
    if (!token) {
      setLoading(false);
      return undefined;
    }

    const controller = new AbortController();

    async function loadIndicators() {
      setLoading(true);
      setError("");

      try {
        const params = new URLSearchParams({
          search,
          status: statusFilter,
          threat_type: typeFilter,
          page: String(page),
          page_size: String(PAGE_SIZE)
        });

        const response = await fetch(
          `${API_URL}/api/intelligence/indicators?${params}`,
          {
            headers: {
              Authorization: `Bearer ${token}`
            },
            cache: "no-store",
            signal: controller.signal
          }
        );

        if (!response.ok) {
          throw new Error(
            `Intelligence API returned ${response.status}`
          );
        }

        const result = await response.json();

        if (!controller.signal.aborted) {
          setData(result);
        }
      } catch (err) {
        if (controller.signal.aborted) return;

        console.error(
          "CyberTrace indicator loading failed:",
          err
        );

        setData(null);
        setError(
          "Could not load threat intelligence records. Check the backend connection."
        );
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    loadIndicators();

    return () => {
      controller.abort();
    };
  }, [
    token,
    search,
    statusFilter,
    typeFilter,
    page,
    refreshKey
  ]);

  /*
   * Search and filter controls.
   */
  const submitSearch = event => {
    event.preventDefault();
    setPage(1);
    setSearch(searchInput.trim());
  };

  const changeStatus = value => {
    setStatusFilter(value);
    setPage(1);
  };

  const changeType = value => {
    setTypeFilter(value);
    setPage(1);
  };

  const refreshResults = () => {
    setRefreshKey(value => value + 1);
  };

  const resetFilters = () => {
    setSearchInput("");
    setSearch("");
    setStatusFilter("all");
    setTypeFilter("all");
    setPage(1);
  };

  /*
   * Export ALL matching indicators, not only the current page.
   *
   * The backend supports up to 100 indicators per request.
   */
  const exportCsv = async () => {
    if (!token || exporting || loading || error) return;

    setExporting(true);
    setExportError("");

    try {
      const allRecords = [];
      let exportPage = 1;
      let expectedPages = 1;

      do {
        const params = new URLSearchParams({
          search,
          status: statusFilter,
          threat_type: typeFilter,
          page: String(exportPage),
          page_size: String(EXPORT_PAGE_SIZE)
        });

        const response = await fetch(
          `${API_URL}/api/intelligence/indicators?${params}`,
          {
            headers: {
              Authorization: `Bearer ${token}`
            },
            cache: "no-store"
          }
        );

        if (!response.ok) {
          throw new Error(
            `Export request failed (${response.status})`
          );
        }

        const result = await response.json();

        if (!Array.isArray(result.items)) {
          throw new Error(
            "Unexpected intelligence API response"
          );
        }

        allRecords.push(...result.items);

        expectedPages = Number(result.total_pages) || 0;
        exportPage += 1;
      } while (exportPage <= expectedPages);

      if (allRecords.length === 0) {
        setExportError("No matching reports to export.");
        return;
      }

      const columns = [
        ["Indicator ID", "id"],
        ["Source", "source"],
        ["External ID", "external_id"],
        ["Indicator Type", "indicator_type"],
        ["Reported URL", "indicator_value"],
        ["Threat Type", "threat_type"],
        ["Reported Status", "status"],
        ["First Seen", "first_seen"],
        ["Last Seen", "last_seen"],
        ["Source Reference", "source_reference"],
        ["Stored At", "created_at"],
        ["Last Updated", "updated_at"]
      ];

      const csv = [
        columns
          .map(([heading]) => csvCell(heading))
          .join(","),

        ...allRecords.map(record =>
          columns
            .map(([, field]) => csvCell(record[field]))
            .join(",")
        )
      ].join("\r\n");

      const blob = new Blob(
        ["\uFEFF", csv],
        {
          type: "text/csv;charset=utf-8;"
        }
      );

      const downloadUrl = URL.createObjectURL(blob);

      const link = document.createElement("a");

      link.href = downloadUrl;

      link.download =
        `CyberTrace_URLhaus_${
          new Date().toISOString().slice(0, 10)
        }.csv`;

      document.body.appendChild(link);
      link.click();
      link.remove();

      window.setTimeout(() => {
        URL.revokeObjectURL(downloadUrl);
      }, 60000);
    } catch (err) {
      console.error(
        "CyberTrace CSV export failed:",
        err
      );

      setExportError(
        "Could not export threat intelligence records. Please try again."
      );
    } finally {
      setExporting(false);
    }
  };

  /*
   * Load complete details for a selected indicator.
   */
  const openDetails = async indicator => {
    setSelectedIndicator(indicator);
    setDetailsLoading(true);
    setDetailsError("");

    try {
      const response = await fetch(
        `${API_URL}/api/intelligence/indicators/${indicator.id}`,
        {
          headers: {
            Authorization: `Bearer ${token}`
          },
          cache: "no-store"
        }
      );

      if (!response.ok) {
        throw new Error(
          `Details request failed (${response.status})`
        );
      }

      const result = await response.json();
      setSelectedIndicator(result);
    } catch (err) {
      console.error(
        "CyberTrace detail loading failed:",
        err
      );

      setDetailsError(
        "Could not retrieve the complete stored record."
      );
    } finally {
      setDetailsLoading(false);
    }
  };

  const closeDetails = () => {
    setSelectedIndicator(null);
    setDetailsError("");
    setDetailsLoading(false);
  };

  const items = Array.isArray(data?.items)
    ? data.items
    : [];

  const total = Number(data?.total || 0);
  const totalPages = Number(data?.total_pages || 0);

  const firstRecord =
    total === 0
      ? 0
      : (page - 1) * PAGE_SIZE + 1;

  const lastRecord = Math.min(
    page * PAGE_SIZE,
    total
  );

  return (
    <section
      id="threat-intelligence-explorer"
      style={{
        marginTop: "28px",
        padding: "24px",
        background: COLORS.background,
        border: `1px solid ${COLORS.border}`,
        borderRadius: "14px",
        minWidth: 0
      }}
    >
      {/* Heading */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          flexWrap: "wrap",
          gap: "16px",
          marginBottom: "22px"
        }}
      >
        <div>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "8px",
              color: COLORS.cyan,
              fontSize: "10px",
              fontWeight: 700,
              letterSpacing: "1.4px",
              marginBottom: "9px"
            }}
          >
            <ShieldAlert size={15} />
            THREAT INTELLIGENCE EXPLORER
          </div>

          <h2
            style={{
              margin: 0,
              color: COLORS.text,
              fontSize: "22px"
            }}
          >
            Investigate reported threats
          </h2>

          <p
            style={{
              color: COLORS.muted,
              fontSize: "12px",
              lineHeight: 1.7,
              marginTop: "9px",
              marginBottom: 0
            }}
          >
            Search, inspect, and export stored malicious
            URL reports from URLhaus.
          </p>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "9px"
          }}
        >
          <button
            type="button"
            onClick={refreshResults}
            disabled={loading || exporting}
            style={{
              ...buttonStyle,
              opacity: loading || exporting ? 0.6 : 1
            }}
          >
            <RefreshCw size={15} />
            Refresh
          </button>

          <button
            type="button"
            onClick={exportCsv}
            disabled={
              loading ||
              exporting ||
              Boolean(error) ||
              total === 0
            }
            style={{
              ...buttonStyle,
              color: COLORS.cyan,
              opacity:
                loading ||
                exporting ||
                Boolean(error) ||
                total === 0
                  ? 0.5
                  : 1
            }}
          >
            {exporting ? (
              <LoaderCircle
                size={15}
                className="spin"
              />
            ) : (
              <Download size={15} />
            )}

            {exporting
              ? "Exporting..."
              : "Export CSV"}
          </button>
        </div>
      </div>

      {/* Search and filters */}
      <div
        style={{
          display: "grid",
          gap: "12px",
          marginBottom: "18px"
        }}
      >
        <form
          onSubmit={submitSearch}
          style={{
            display: "flex",
            gap: "9px",
            flexWrap: "wrap"
          }}
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "9px",
              flex: "1 1 260px",
              paddingLeft: "12px",
              border: `1px solid ${COLORS.border}`,
              borderRadius: "8px",
              background: "rgba(7,17,29,0.9)"
            }}
          >
            <Search
              size={17}
              color={COLORS.muted}
            />

            <input
              type="search"
              value={searchInput}
              onChange={event =>
                setSearchInput(event.target.value)
              }
              placeholder="Search URL, threat type, or source ID..."
              aria-label="Search threat indicators"
              style={{
                flex: 1,
                width: "100%",
                minWidth: 0,
                padding: "12px 9px 12px 0",
                border: "none",
                outline: "none",
                background: "transparent",
                color: COLORS.text,
                fontSize: "12px"
              }}
            />
          </div>

          <button
            type="submit"
            style={buttonStyle}
          >
            <Search size={15} />
            Search
          </button>
        </form>

        <div
          style={{
            display: "flex",
            gap: "10px",
            flexWrap: "wrap",
            alignItems: "center"
          }}
        >
          <Filter
            size={15}
            color={COLORS.muted}
          />

          <select
            aria-label="Filter by reported status"
            value={statusFilter}
            onChange={event =>
              changeStatus(event.target.value)
            }
            style={{
              ...inputStyle,
              flex: "1 1 150px"
            }}
          >
            <option value="all">
              All statuses
            </option>

            {filterOptions.statuses.map(status => (
              <option
                key={status}
                value={status}
              >
                {formatLabel(status)}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by threat type"
            value={typeFilter}
            onChange={event =>
              changeType(event.target.value)
            }
            style={{
              ...inputStyle,
              flex: "1 1 170px"
            }}
          >
            <option value="all">
              All threat types
            </option>

            {filterOptions.threat_types.map(type => (
              <option
                key={type}
                value={type}
              >
                {formatLabel(type)}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={resetFilters}
            style={buttonStyle}
          >
            <X size={14} />
            Clear Filters
          </button>
        </div>
      </div>

      {/* Result summary */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "10px",
          marginBottom: "14px",
          color: COLORS.muted,
          fontSize: "12px"
        }}
      >
        <span>
          {loading
            ? "Loading indicators..."
            : `${total.toLocaleString("en-IN")} matching reports`}
        </span>

        <span>
          {total > 0
            ? `Showing ${firstRecord}–${lastRecord}`
            : "No results to display"}
        </span>
      </div>

      {/* API error */}
      {error && (
        <div
          role="alert"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "9px",
            padding: "14px",
            borderRadius: "8px",
            background: "rgba(127,29,29,0.16)",
            color: "#fda4af",
            marginBottom: "15px",
            fontSize: "12px"
          }}
        >
          <AlertTriangle size={17} />
          {error}
        </div>
      )}

      {/* CSV export error */}
      {exportError && (
        <div
          role="alert"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "9px",
            padding: "14px",
            borderRadius: "8px",
            background: "rgba(127,29,29,0.16)",
            color: "#fda4af",
            marginBottom: "15px",
            fontSize: "12px"
          }}
        >
          <AlertTriangle size={17} />
          {exportError}
        </div>
      )}

      {/* Results table */}
      <div
        style={{
          overflowX: "auto",
          border: `1px solid ${COLORS.border}`,
          borderRadius: "9px"
        }}
      >
        <table
          style={{
            width: "100%",
            borderCollapse: "collapse",
            textAlign: "left",
            minWidth: "720px"
          }}
        >
          <thead>
            <tr
              style={{
                background: "rgba(15,35,52,0.9)"
              }}
            >
              {[
                "Reported URL",
                "Threat Type",
                "Status",
                "First Seen",
                "Details"
              ].map(heading => (
                <th
                  key={heading}
                  style={{
                    padding: "13px 12px",
                    color: COLORS.muted,
                    fontSize: "10px",
                    fontWeight: 700,
                    textTransform: "uppercase",
                    letterSpacing: "0.7px",
                    borderBottom:
                      `1px solid ${COLORS.border}`
                  }}
                >
                  {heading}
                </th>
              ))}
            </tr>
          </thead>

          <tbody>
            {loading ? (
              <tr>
                <td
                  colSpan={5}
                  style={{
                    padding: "35px",
                    textAlign: "center",
                    color: COLORS.muted
                  }}
                >
                  <LoaderCircle
                    size={19}
                    className="spin"
                    style={{
                      verticalAlign: "middle",
                      marginRight: "9px"
                    }}
                  />
                  Loading threat reports...
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td
                  colSpan={5}
                  style={{
                    padding: "35px",
                    textAlign: "center",
                    color: COLORS.muted,
                    fontSize: "12px"
                  }}
                >
                  {error
                    ? "Unable to display reports."
                    : "No matching threat indicators found."}
                </td>
              </tr>
            ) : (
              items.map(item => (
                <tr
                  key={item.id}
                  style={{
                    borderBottom:
                      "1px solid rgba(100,155,185,0.12)"
                  }}
                >
                  <td
                    style={{
                      padding: "13px 12px",
                      maxWidth: "300px",
                      minWidth: "180px",
                      color: COLORS.text,
                      fontSize: "12px",
                      overflowWrap: "anywhere",
                      lineHeight: 1.6
                    }}
                  >
                    {item.indicator_value ||
                      "Unavailable"}
                  </td>

                  <td
                    style={{
                      padding: "13px 12px",
                      color: COLORS.muted,
                      fontSize: "12px"
                    }}
                  >
                    {formatLabel(item.threat_type)}
                  </td>

                  <td
                    style={{
                      padding: "13px 12px",
                      fontSize: "11px",
                      fontWeight: 700,
                      color: getStatusColor(item.status)
                    }}
                  >
                    {item.status
                      ? `Reported ${item.status}`
                      : "Unknown"}
                  </td>

                  <td
                    style={{
                      padding: "13px 12px",
                      color: COLORS.muted,
                      fontSize: "11px",
                      whiteSpace: "nowrap"
                    }}
                  >
                    {formatDate(item.first_seen)}
                  </td>

                  <td
                    style={{
                      padding: "13px 12px"
                    }}
                  >
                    <button
                      type="button"
                      onClick={() =>
                        openDetails(item)
                      }
                      style={{
                        ...buttonStyle,
                        padding: "7px 10px",
                        color: COLORS.cyan
                      }}
                    >
                      <FileSearch size={14} />
                      Inspect
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "12px",
          marginTop: "18px"
        }}
      >
        <span
          style={{
            color: COLORS.muted,
            fontSize: "12px"
          }}
        >
          Page {page} of {Math.max(totalPages, 1)}
        </span>

        <div
          style={{
            display: "flex",
            gap: "8px"
          }}
        >
          <button
            type="button"
            disabled={loading || page <= 1}
            onClick={() =>
              setPage(value => Math.max(1, value - 1))
            }
            style={{
              ...buttonStyle,
              opacity:
                loading || page <= 1 ? 0.45 : 1
            }}
          >
            <ChevronLeft size={15} />
            Previous
          </button>

          <button
            type="button"
            disabled={
              loading ||
              totalPages === 0 ||
              page >= totalPages
            }
            onClick={() =>
              setPage(value => value + 1)
            }
            style={{
              ...buttonStyle,
              opacity:
                loading ||
                totalPages === 0 ||
                page >= totalPages
                  ? 0.45
                  : 1
            }}
          >
            Next
            <ChevronRight size={15} />
          </button>
        </div>
      </div>

      <p
        style={{
          color: COLORS.muted,
          fontSize: "11px",
          lineHeight: 1.7,
          marginTop: "18px",
          marginBottom: 0
        }}
      >
        Source: URLhaus. These are stored reports of
        malicious URLs. Reported status is based on
        the source data last saved by CyberTrace,
        not a fresh verification of each URL.
      </p>

      {/* Indicator detail dialog */}
      {selectedIndicator && (
        <div
          role="presentation"
          onMouseDown={event => {
            if (event.target === event.currentTarget) {
              closeDetails();
            }
          }}
          style={{
            position: "fixed",
            inset: 0,
            zIndex: 9999,
            background: "rgba(0, 5, 12, 0.82)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "18px"
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Threat indicator details"
            style={{
              width: "100%",
              maxWidth: "650px",
              maxHeight: "85vh",
              overflowY: "auto",
              padding: "24px",
              borderRadius: "14px",
              background: "#0b1928",
              border:
                "1px solid rgba(100,155,185,0.35)",
              boxShadow:
                "0 20px 70px rgba(0,0,0,0.5)"
            }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "12px",
                marginBottom: "15px"
              }}
            >
              <h3
                style={{
                  margin: 0,
                  fontSize: "19px",
                  color: COLORS.text
                }}
              >
                Threat indicator details
              </h3>

              <button
                type="button"
                onClick={closeDetails}
                aria-label="Close details"
                style={buttonStyle}
              >
                <X size={17} />
              </button>
            </div>

            {detailsLoading && (
              <p
                style={{
                  color: COLORS.muted,
                  fontSize: "12px"
                }}
              >
                Loading complete indicator details...
              </p>
            )}

            {detailsError && (
              <p
                role="alert"
                style={{
                  color: COLORS.red,
                  fontSize: "12px"
                }}
              >
                {detailsError}
              </p>
            )}

            <DetailRow label="Indicator ID">
              {selectedIndicator.id}
            </DetailRow>

            <DetailRow label="Reported URL">
              {selectedIndicator.indicator_value ||
                "Unavailable"}
            </DetailRow>

            <DetailRow label="Source">
              {selectedIndicator.source ||
                "Unknown"}
            </DetailRow>

            <DetailRow label="External ID">
              {selectedIndicator.external_id ||
                "Not available"}
            </DetailRow>

            <DetailRow label="Indicator type">
              {formatLabel(
                selectedIndicator.indicator_type
              )}
            </DetailRow>

            <DetailRow label="Threat type">
              {formatLabel(
                selectedIndicator.threat_type
              )}
            </DetailRow>

            <DetailRow label="Reported status">
              <span
                style={{
                  color: getStatusColor(
                    selectedIndicator.status
                  )
                }}
              >
                {formatLabel(
                  selectedIndicator.status
                )}
              </span>
            </DetailRow>

            <DetailRow label="First seen">
              {formatDate(
                selectedIndicator.first_seen
              )}
            </DetailRow>

            <DetailRow label="Last seen">
              {formatDate(
                selectedIndicator.last_seen
              )}
            </DetailRow>

            <DetailRow label="Stored at">
              {formatDate(
                selectedIndicator.created_at
              )}
            </DetailRow>

            <DetailRow label="Last updated">
              {formatDate(
                selectedIndicator.updated_at
              )}
            </DetailRow>

            <DetailRow label="Source report">
              {isSafeSourceLink(
                selectedIndicator.source_reference
              ) ? (
                <a
                  href={
                    selectedIndicator.source_reference
                  }
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: "6px",
                    color: COLORS.cyan,
                    textDecoration: "none"
                  }}
                >
                  View original URLhaus report
                  <ExternalLink size={14} />
                </a>
              ) : (
                "Not available"
              )}
            </DetailRow>

            <p
              style={{
                marginTop: "20px",
                marginBottom: 0,
                color: COLORS.muted,
                fontSize: "11px",
                lineHeight: 1.7
              }}
            >
              CyberTrace displays the stored
              intelligence record. It does not
              automatically visit or execute the
              reported malicious URL.
            </p>
          </div>
        </div>
      )}
    </section>
  );
}
