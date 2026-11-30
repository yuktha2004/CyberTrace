
import {
  useEffect,
  useMemo,
  useRef,
  useState
} from "react";

import Globe from "react-globe.gl";
import "./ThreatGlobe.css";

/*
  CYBERTRACE — ELECTRIC GLOBAL NETWORK

  City locations are geographic reference points.

  Network connections and animated electric pulses
  are illustrative visual effects only.

  They do not represent verified live attacks,
  attacker origins, or measured network traffic.
*/

const WORLD_CITIES = [
  // NORTH AMERICA
  {
    name: "New York",
    country: "USA",
    region: "North America",
    lat: 40.7128,
    lng: -74.006
  },
  {
    name: "Los Angeles",
    country: "USA",
    region: "North America",
    lat: 34.0522,
    lng: -118.2437
  },
  {
    name: "San Francisco",
    country: "USA",
    region: "North America",
    lat: 37.7749,
    lng: -122.4194
  },
  {
    name: "Chicago",
    country: "USA",
    region: "North America",
    lat: 41.8781,
    lng: -87.6298
  },
  {
    name: "Washington DC",
    country: "USA",
    region: "North America",
    lat: 38.9072,
    lng: -77.0369
  },
  {
    name: "Toronto",
    country: "Canada",
    region: "North America",
    lat: 43.6532,
    lng: -79.3832
  },
  {
    name: "Vancouver",
    country: "Canada",
    region: "North America",
    lat: 49.2827,
    lng: -123.1207
  },
  {
    name: "Mexico City",
    country: "Mexico",
    region: "North America",
    lat: 19.4326,
    lng: -99.1332
  },

  // SOUTH AMERICA
  {
    name: "São Paulo",
    country: "Brazil",
    region: "South America",
    lat: -23.5505,
    lng: -46.6333
  },
  {
    name: "Buenos Aires",
    country: "Argentina",
    region: "South America",
    lat: -34.6037,
    lng: -58.3816
  },
  {
    name: "Santiago",
    country: "Chile",
    region: "South America",
    lat: -33.4489,
    lng: -70.6693
  },

  // EUROPE
  {
    name: "London",
    country: "UK",
    region: "Europe",
    lat: 51.5072,
    lng: -0.1276
  },
  {
    name: "Paris",
    country: "France",
    region: "Europe",
    lat: 48.8566,
    lng: 2.3522
  },
  {
    name: "Berlin",
    country: "Germany",
    region: "Europe",
    lat: 52.52,
    lng: 13.405
  },
  {
    name: "Amsterdam",
    country: "Netherlands",
    region: "Europe",
    lat: 52.3676,
    lng: 4.9041
  },
  {
    name: "Madrid",
    country: "Spain",
    region: "Europe",
    lat: 40.4168,
    lng: -3.7038
  },
  {
    name: "Rome",
    country: "Italy",
    region: "Europe",
    lat: 41.9028,
    lng: 12.4964
  },
  {
    name: "Zurich",
    country: "Switzerland",
    region: "Europe",
    lat: 47.3769,
    lng: 8.5417
  },
  {
    name: "Moscow",
    country: "Russia",
    region: "Europe",
    lat: 55.7558,
    lng: 37.6173
  },
  {
    name: "Istanbul",
    country: "Türkiye",
    region: "Europe",
    lat: 41.0082,
    lng: 28.9784
  },

  // MIDDLE EAST
  {
    name: "Dubai",
    country: "UAE",
    region: "Middle East",
    lat: 25.2048,
    lng: 55.2708
  },
  {
    name: "Riyadh",
    country: "Saudi Arabia",
    region: "Middle East",
    lat: 24.7136,
    lng: 46.6753
  },
  {
    name: "Doha",
    country: "Qatar",
    region: "Middle East",
    lat: 25.2854,
    lng: 51.531
  },

  // AFRICA
  {
    name: "Cairo",
    country: "Egypt",
    region: "Africa",
    lat: 30.0444,
    lng: 31.2357
  },
  {
    name: "Nairobi",
    country: "Kenya",
    region: "Africa",
    lat: -1.2921,
    lng: 36.8219
  },
  {
    name: "Lagos",
    country: "Nigeria",
    region: "Africa",
    lat: 6.5244,
    lng: 3.3792
  },
  {
    name: "Johannesburg",
    country: "South Africa",
    region: "Africa",
    lat: -26.2041,
    lng: 28.0473
  },

  // INDIA
  {
    name: "New Delhi",
    country: "India",
    region: "India",
    lat: 28.6139,
    lng: 77.209
  },
  {
    name: "Mumbai",
    country: "India",
    region: "India",
    lat: 19.076,
    lng: 72.8777
  },
  {
    name: "Bengaluru",
    country: "India",
    region: "India",
    lat: 12.9716,
    lng: 77.5946
  },
  {
    name: "Mysuru",
    country: "India",
    region: "India",
    lat: 12.2958,
    lng: 76.6394
  },
  {
    name: "Hyderabad",
    country: "India",
    region: "India",
    lat: 17.385,
    lng: 78.4867
  },
  {
    name: "Chennai",
    country: "India",
    region: "India",
    lat: 13.0827,
    lng: 80.2707
  },
  {
    name: "Kolkata",
    country: "India",
    region: "India",
    lat: 22.5726,
    lng: 88.3639
  },
  {
    name: "Pune",
    country: "India",
    region: "India",
    lat: 18.5204,
    lng: 73.8567
  },

  // ASIA PACIFIC
  {
    name: "Singapore",
    country: "Singapore",
    region: "Asia Pacific",
    lat: 1.3521,
    lng: 103.8198
  },
  {
    name: "Bangkok",
    country: "Thailand",
    region: "Asia Pacific",
    lat: 13.7563,
    lng: 100.5018
  },
  {
    name: "Kuala Lumpur",
    country: "Malaysia",
    region: "Asia Pacific",
    lat: 3.139,
    lng: 101.6869
  },
  {
    name: "Jakarta",
    country: "Indonesia",
    region: "Asia Pacific",
    lat: -6.2088,
    lng: 106.8456
  },
  {
    name: "Manila",
    country: "Philippines",
    region: "Asia Pacific",
    lat: 14.5995,
    lng: 120.9842
  },
  {
    name: "Hong Kong",
    country: "China",
    region: "Asia Pacific",
    lat: 22.3193,
    lng: 114.1694
  },
  {
    name: "Shanghai",
    country: "China",
    region: "Asia Pacific",
    lat: 31.2304,
    lng: 121.4737
  },
  {
    name: "Beijing",
    country: "China",
    region: "Asia Pacific",
    lat: 39.9042,
    lng: 116.4074
  },
  {
    name: "Seoul",
    country: "South Korea",
    region: "Asia Pacific",
    lat: 37.5665,
    lng: 126.978
  },
  {
    name: "Tokyo",
    country: "Japan",
    region: "Asia Pacific",
    lat: 35.6762,
    lng: 139.6503
  },
  {
    name: "Osaka",
    country: "Japan",
    region: "Asia Pacific",
    lat: 34.6937,
    lng: 135.5023
  },

  // OCEANIA
  {
    name: "Sydney",
    country: "Australia",
    region: "Oceania",
    lat: -33.8688,
    lng: 151.2093
  },
  {
    name: "Melbourne",
    country: "Australia",
    region: "Oceania",
    lat: -37.8136,
    lng: 144.9631
  },
  {
    name: "Auckland",
    country: "New Zealand",
    region: "Oceania",
    lat: -36.8485,
    lng: 174.7633
  }
];

/*
  Each connection has a steady base layer.

  Bright electric pulses use a second layer
  that remains mounted, preventing animation resets.
*/

const ROUTE_PAIRS = [
  ["New York", "London"],
  ["New York", "Tokyo"],
  ["San Francisco", "Singapore"],
  ["Los Angeles", "Sydney"],
  ["Toronto", "Paris"],
  ["London", "Dubai"],
  ["London", "Mumbai"],
  ["Paris", "New Delhi"],
  ["Berlin", "Singapore"],
  ["Dubai", "Bengaluru"],
  ["Dubai", "Singapore"],
  ["Mumbai", "Singapore"],
  ["New Delhi", "Tokyo"],
  ["Bengaluru", "Singapore"],
  ["Hyderabad", "Dubai"],
  ["Singapore", "Tokyo"],
  ["Singapore", "Sydney"],
  ["Tokyo", "Seoul"],
  ["Tokyo", "Sydney"],
  ["Hong Kong", "New York"],
  ["São Paulo", "London"],
  ["Johannesburg", "Dubai"],
  ["Sydney", "Auckland"]
];

const ROUTE_COLORS = [
  "#38d9ff",
  "#ff536b",
  "#ffffff",
  "#ffc36b"
];

const PRIORITY_CITIES = new Set([
  "New York",
  "London",
  "Paris",
  "Dubai",
  "Mumbai",
  "New Delhi",
  "Bengaluru",
  "Singapore",
  "Tokyo",
  "Seoul",
  "Sydney",
  "São Paulo"
]);

const REGIONS = [
  "All Regions",
  "North America",
  "South America",
  "Europe",
  "Middle East",
  "Africa",
  "India",
  "Asia Pacific",
  "Oceania"
];

const CITY_LOOKUP = new Map(
  WORLD_CITIES.map(city => [city.name, city])
);

const ROUTES = ROUTE_PAIRS.flatMap(
  ([startName, endName], index) => {
    const start = CITY_LOOKUP.get(startName);
    const end = CITY_LOOKUP.get(endName);

    if (!start || !end) {
      return [];
    }

    const color = ROUTE_COLORS[index % ROUTE_COLORS.length];

    const shared = {
      startLat: start.lat,
      startLng: start.lng,
      endLat: end.lat,
      endLng: end.lng,
      startName,
      endName,
      routeIndex: index
    };

    return [
      {
        ...shared,
        id: `base-${index}`,
        layer: "base",
        color
      },
      {
        ...shared,
        id: `pulse-${index}`,
        layer: "pulse",
        color
      }
    ];
  }
);

const CONTROL_STYLE = {
  background: "rgba(9,21,34,0.88)",
  border: "1px solid rgba(105,175,205,0.28)",
  borderRadius: "7px",
  color: "#e0f4ff",
  padding: "8px 10px",
  fontSize: "11px",
  cursor: "pointer"
};

export default function ThreatGlobe() {
  const globeRef = useRef(null);
  const containerRef = useRef(null);

  const [dimensions, setDimensions] = useState({
    width: 900,
    height: 600
  });

  const [showAllCities, setShowAllCities] = useState(false);
  const [showConnections, setShowConnections] = useState(true);

  const [selectedRegion, setSelectedRegion] = useState(
    "All Regions"
  );

  const [searchText, setSearchText] = useState("");
  const [selectedCity, setSelectedCity] = useState(null);
  const [rotationPaused, setRotationPaused] = useState(false);

  /*
    Match the globe canvas to the available
    borderless Dashboard space.
  */
  useEffect(() => {
    const container = containerRef.current;

    if (!container) {
      return undefined;
    }

    const updateDimensions = () => {
      const width = container.clientWidth;
      const height = container.clientHeight;

      if (!width || !height) {
        return;
      }

      setDimensions(previous => {
        if (
          previous.width === width &&
          previous.height === height
        ) {
          return previous;
        }

        return { width, height };
      });
    };

    updateDimensions();

    if (typeof ResizeObserver !== "undefined") {
      const observer = new ResizeObserver(
        updateDimensions
      );

      observer.observe(container);

      return () => observer.disconnect();
    }

    window.addEventListener(
      "resize",
      updateDimensions
    );

    return () => {
      window.removeEventListener(
        "resize",
        updateDimensions
      );
    };
  }, []);

  /*
    Configure the camera and globe rotation.
  */
  useEffect(() => {
    const globe = globeRef.current;

    if (!globe) {
      return;
    }

    globe.pointOfView(
      {
        lat: 20,
        lng: 75,
        altitude: 1.85
      },
      1000
    );

    const controls = globe.controls();

    if (!controls) {
      return;
    }

    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.12;
    controls.enableZoom = true;
    controls.enablePan = false;
  }, []);

  useEffect(() => {
    const controls = globeRef.current?.controls();

    if (!controls) {
      return;
    }

    controls.autoRotate = !rotationPaused;
  }, [rotationPaused]);

  /*
    Filter cities by region and search text.
  */
  const filteredCities = useMemo(() => {
    const query = searchText.trim().toLowerCase();

    return WORLD_CITIES.filter(city => {
      const regionMatches =
        selectedRegion === "All Regions" ||
        city.region === selectedRegion;

      const searchMatches =
        !query ||
        `${city.name} ${city.country}`
          .toLowerCase()
          .includes(query);

      return regionMatches && searchMatches;
    });
  }, [selectedRegion, searchText]);

  /*
    Major cities appear by default.

    All Cities enables the complete set of labels.
  */
  const labeledCities = useMemo(() => {
    return filteredCities.filter(city => {
      return (
        showAllCities ||
        PRIORITY_CITIES.has(city.name) ||
        selectedCity?.name === city.name
      );
    });
  }, [
    filteredCities,
    showAllCities,
    selectedCity
  ]);

  /*
    Keep route objects stable.

    Base routes stay visible while bright pulses
    move continuously over selected connections.
  */
  const visibleRoutes = useMemo(() => {
    if (!showConnections) {
      return [];
    }

    const allowedCities = new Set(
      filteredCities.map(city => city.name)
    );

    return ROUTES.filter(route => {
      return (
        allowedCities.has(route.startName) &&
        allowedCities.has(route.endName)
      );
    });
  }, [filteredCities, showConnections]);

  /*
    City nodes are colored independently of routes.
  */
  const cityPoints = useMemo(() => {
    return filteredCities.map((city, index) => ({
      ...city,
      color: ROUTE_COLORS[index % ROUTE_COLORS.length],
      selected: selectedCity?.name === city.name
    }));
  }, [filteredCities, selectedCity]);

  /*
    Rings pulse at staggered intervals.

    Their locations are illustrative, not
    reported security events.
  */
  const cityRings = useMemo(() => {
    return filteredCities
      .filter((city, index) => index % 4 === 0)
      .map((city, index) => ({
        ...city,
        color: ROUTE_COLORS[index % ROUTE_COLORS.length],
        delay: (index % 5) * 750
      }));
  }, [filteredCities]);

  const flyToCity = city => {
    setSelectedCity(city);

    globeRef.current?.pointOfView(
      {
        lat: city.lat,
        lng: city.lng,
        altitude: 1.35
      },
      1200
    );
  };

  const selectRegion = region => {
    setSelectedRegion(region);
    setSelectedCity(null);

    const cameras = {
      "All Regions": { lat: 20, lng: 75 },
      "North America": { lat: 38, lng: -100 },
      "South America": { lat: -18, lng: -60 },
      Europe: { lat: 49, lng: 14 },
      "Middle East": { lat: 27, lng: 48 },
      Africa: { lat: 0, lng: 20 },
      India: { lat: 21, lng: 78 },
      "Asia Pacific": { lat: 24, lng: 115 },
      Oceania: { lat: -29, lng: 151 }
    };

    globeRef.current?.pointOfView(
      {
        ...cameras[region],
        altitude: region === "All Regions"
          ? 1.85
          : 1.5
      },
      1200
    );
  };

  const resetView = () => {
    setSelectedRegion("All Regions");
    setSearchText("");
    setSelectedCity(null);

    globeRef.current?.pointOfView(
      {
        lat: 20,
        lng: 75,
        altitude: 1.85
      },
      1200
    );
  };

  return (
    <div
      ref={containerRef}
      className="threat-globe-wrapper"
      style={{
        position: "relative",
        width: "100%",
        height: "100%",
        minHeight: "500px",
        overflow: "hidden",
        background: "transparent",
        border: "none",
        borderRadius: 0
      }}
    >
      <Globe
        ref={globeRef}
        width={dimensions.width}
        height={dimensions.height}
        backgroundColor="rgba(0,0,0,0)"
        globeImageUrl="https://unpkg.com/three-globe/example/img/earth-night.jpg"
        bumpImageUrl="https://unpkg.com/three-globe/example/img/earth-topology.png"
        showAtmosphere={true}
        atmosphereColor="#47b9e5"
        atmosphereAltitude={0.13}

        pointsData={cityPoints}
        pointLat="lat"
        pointLng="lng"
        pointColor={city =>
          city.selected ? "#ffffff" : city.color
        }
        pointRadius={city =>
          city.selected ? 0.45 : 0.22
        }
        pointAltitude={0.015}
        pointResolution={12}
        pointsMerge={false}
        onPointClick={flyToCity}

        labelsData={labeledCities}
        labelLat="lat"
        labelLng="lng"
        labelText="name"
        labelSize={city =>
          selectedCity?.name === city.name
            ? 0.85
            : PRIORITY_CITIES.has(city.name)
              ? 0.72
              : 0.48
        }
        labelDotRadius={0.15}
        labelColor={() => "#e9f8ff"}
        labelAltitude={0.03}
        labelResolution={2}
        labelIncludeDot={true}
        onLabelClick={flyToCity}

        ringsData={cityRings}
        ringLat="lat"
        ringLng="lng"
        ringColor={city => [
          city.color,
          city.color,
          "rgba(0,0,0,0)"
        ]}
        ringMaxRadius={1.7}
        ringPropagationSpeed={0.35}
        ringRepeatPeriod={4600}

        arcsData={visibleRoutes}
        arcStartLat="startLat"
        arcStartLng="startLng"
        arcEndLat="endLat"
        arcEndLng="endLng"
        arcColor={route => {
          if (route.layer === "base") {
            return [
              "rgba(55,130,160,0.22)",
              "rgba(90,170,200,0.30)"
            ];
          }

          return [
            route.color,
            "#ffffff"
          ];
        }}
        arcStroke={route =>
          route.layer === "base" ? 0.18 : 0.55
        }
        arcAltitudeAutoScale={0.15}
        arcDashLength={route =>
          route.layer === "base" ? 1 : 0.10
        }
        arcDashGap={route =>
          route.layer === "base" ? 0 : 0.90
        }
        arcDashInitialGap={route =>
          route.layer === "base"
            ? 0
            : (route.routeIndex * 0.137) % 1
        }
        arcDashAnimateTime={route =>
          route.layer === "base"
            ? 0
            : 7000 + (route.routeIndex % 4) * 1000
        }
        arcsTransitionDuration={0}
        animateIn={true}
      />

      {/* Small simulation label */}
      <div
        style={{
          position: "absolute",
          top: "12px",
          left: "12px",
          zIndex: 5,
          pointerEvents: "none",
          fontSize: "10px",
          color: "#86b3c8",
          letterSpacing: "1px"
        }}
      >
        CYBERTRACE · ILLUSTRATIVE GLOBAL NETWORK
      </div>

      {/* Compact controls */}
      <div
        style={{
          position: "absolute",
          top: "42px",
          right: "12px",
          zIndex: 6,
          display: "flex",
          flexDirection: "column",
          alignItems: "flex-end",
          gap: "8px",
          maxWidth: "calc(100% - 24px)"
        }}
      >
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            justifyContent: "flex-end",
            gap: "7px"
          }}
        >
          <select
            aria-label="Select region"
            value={selectedRegion}
            onChange={event =>
              selectRegion(event.target.value)
            }
            style={CONTROL_STYLE}
          >
            {REGIONS.map(region => (
              <option key={region} value={region}>
                {region}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() =>
              setShowAllCities(value => !value)
            }
            style={CONTROL_STYLE}
          >
            {showAllCities
              ? "Major Cities"
              : "All Cities"}
          </button>

          <button
            type="button"
            onClick={() =>
              setShowConnections(value => !value)
            }
            style={CONTROL_STYLE}
          >
            {showConnections
              ? "Hide Links"
              : "Show Links"}
          </button>

          <button
            type="button"
            onClick={() =>
              setRotationPaused(value => !value)
            }
            style={CONTROL_STYLE}
          >
            {rotationPaused
              ? "Resume Rotation"
              : "Pause Rotation"}
          </button>
        </div>

        <div
          style={{
            display: "flex",
            gap: "7px",
            justifyContent: "flex-end",
            flexWrap: "wrap"
          }}
        >
          <input
            type="search"
            aria-label="Search city"
            placeholder="Search city..."
            value={searchText}
            onChange={event =>
              setSearchText(event.target.value)
            }
            style={{
              ...CONTROL_STYLE,
              width: "165px",
              cursor: "text"
            }}
          />

          <button
            type="button"
            onClick={resetView}
            style={CONTROL_STYLE}
          >
            Reset View
          </button>
        </div>
      </div>
    </div>
  );
}
