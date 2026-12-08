//! Cloudflare's data centres: the continent of one (spec 4.1 Round trip) and where it is (spec 4.1 Relay).

mod places;

/// The data centre a request came in through: `CF-Ray`'s suffix, three capitals (`…-FRA`).
pub(crate) fn of_ray(cf_ray: &str) -> Option<&str> {
    let (_, colo) = cf_ray.rsplit_once('-')?;
    (colo.len() == 3 && colo.bytes().all(|b| b.is_ascii_uppercase())).then_some(colo)
}

/// Where a data centre is, by its IATA code (either case): latitude and longitude in degrees; `None` for one not in
/// Cloudflare's list (`dev/colos.py`).
pub(crate) fn place(code: &str) -> Option<(f64, f64)> {
    let code: [u8; 3] = code.to_ascii_uppercase().into_bytes().try_into().ok()?;
    let i = places::PLACES.binary_search_by(|(c, _, _)| c.cmp(&code)).ok()?;
    let (_, lat, lon) = places::PLACES[i];
    Some((f64::from(lat) / 10.0, f64::from(lon) / 10.0))
}

/// The great-circle distance between two places, in km.
pub(crate) fn km((lat1, lon1): (f64, f64), (lat2, lon2): (f64, f64)) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let (dp, dl) = ((lat2 - lat1).to_radians(), (lon2 - lon1).to_radians());
    let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6371.0 * a.sqrt().min(1.0).asin()
}

/// The continent of the proxy's data centre (spec 4.1 Round trip).
pub(crate) fn continent(cf_ray: &str) -> usize {
    let Some((_, colo)) = cf_ray.rsplit_once('-') else { return 3 };
    match colo {
        "AMS" | "ARN" | "ATH" | "BCN" | "BEG" | "BER" | "BLQ" | "BOD" | "BRU" | "BTS" | "BUD" | "CDG" | "CPH"
        | "DME" | "DUB" | "DUS" | "EDI" | "FCO" | "FRA" | "GVA" | "HAM" | "HEL" | "IST" | "KBP" | "KEF" | "KIV"
        | "LED" | "LHR" | "LIS" | "LJU" | "LUX" | "LYS" | "MAD" | "MAN" | "MRS" | "MUC" | "MXP" | "NAP" | "OSL"
        | "OTP" | "PMO" | "PRG" | "RIX" | "SKG" | "SOF" | "SOU" | "STR" | "SVQ" | "TLL" | "TXL" | "VIE" | "VNO"
        | "WAW" | "ZAG" | "ZRH" => 0,
        "ABQ" | "ANC" | "ASU" | "ATL" | "AUS" | "BGR" | "BNA" | "BOG" | "BOS" | "BSB" | "BUF" | "CLT" | "CMH"
        | "COR" | "CUR" | "CWB" | "DEN" | "DFW" | "DTW" | "ELP" | "EWR" | "EZE" | "FOR" | "FSD" | "GDL" | "GIG"
        | "GRU" | "GUA" | "GYE" | "GYN" | "HNL" | "IAD" | "IAH" | "IND" | "JAX" | "JFK" | "LAS" | "LAX" | "LIM"
        | "MCI" | "MCO" | "MDE" | "MEM" | "MEX" | "MIA" | "MSP" | "OMA" | "ORD" | "PDX" | "PHL" | "PHX" | "PIT"
        | "POA" | "PTY" | "QRO" | "REC" | "RIC" | "SAL" | "SAN" | "SCL" | "SEA" | "SJC" | "SJO" | "SJU" | "SLC"
        | "SMF" | "STL" | "TPA" | "UIO" | "YEG" | "YHZ" | "YOW" | "YUL" | "YVR" | "YWG" | "YXE" | "YYC" | "YYZ" => 1,
        "ALA" | "AMD" | "AMM" | "AUH" | "BAH" | "BEY" | "BKK" | "BLR" | "BOM" | "CAN" | "CCU" | "CEB" | "CGK"
        | "CGO" | "CMB" | "CTU" | "DAC" | "DAD" | "DEL" | "DOH" | "DXB" | "FOC" | "FUK" | "HAN" | "HGH" | "HKG"
        | "HND" | "HYD" | "ICN" | "ISB" | "JED" | "KBL" | "KHH" | "KHI" | "KIX" | "KMG" | "KTM" | "KUL" | "KWI"
        | "LHE" | "MAA" | "MCT" | "MNL" | "NKG" | "NRT" | "OKA" | "PEK" | "PNH" | "PVG" | "RGN" | "RUH" | "SGN"
        | "SIN" | "SZX" | "TAO" | "TAS" | "TBS" | "TLV" | "TPE" | "UBN" | "WUH" | "XIY" => 2,
        _ => 3,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn continents_by_ray_suffix() {
        for (ray, continent) in [
            ("abc-FRA", 0),
            ("abc-GRU", 1),
            ("abc-extra-NRT", 2),
            ("abc-DXB", 2),
            ("abc-SYD", 3),
            ("abc-JNB", 3),
            ("abc-XYZ", 3),
            ("FRA", 3),
            ("abc-", 3),
        ] {
            assert_eq!(super::continent(ray), continent);
        }
    }

    #[test]
    fn the_table_is_sorted_and_names_the_places() {
        let places = &super::places::PLACES;
        assert!(places.len() > 250, "Cloudflare's list: {}", places.len());
        assert!(places.windows(2).all(|w| w[0].0 < w[1].0), "sorted by code, each once");
        assert!(places.iter().all(|(_, lat, lon)| lat.abs() <= 900 && lon.abs() <= 1800));
        let (lat, lon) = super::place("FRA").unwrap();
        assert!((lat - 50.0).abs() < 0.5 && (lon - 8.6).abs() < 0.5, "{lat} {lon}");
        assert_eq!(super::place("fra"), super::place("FRA"), "a zone is lower case");
        for gone in ["XYZ", "FR", "FRAA", ""] {
            assert_eq!(super::place(gone), None, "{gone}");
        }
    }

    #[test]
    fn every_data_centre_seen_has_a_place() {
        let seen: Vec<&str> = include_str!("colo/seen.txt")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .flat_map(str::split_whitespace)
            .collect();
        assert!(seen.len() > 100, "{}", seen.len());
        let missing: Vec<&&str> = seen.iter().filter(|c| super::place(c).is_none()).collect();
        assert!(missing.is_empty(), "seen, without a place (dev/colos.py): {missing:?}");
    }

    #[test]
    fn distances_between_data_centres() {
        let km = |a: &str, b: &str| super::km(super::place(a).unwrap(), super::place(b).unwrap());
        assert_eq!(km("FRA", "FRA"), 0.0);
        assert!((350.0..420.0).contains(&km("AMS", "FRA")), "{}", km("AMS", "FRA"));
        assert!((9000.0..9600.0).contains(&km("FRA", "NRT")), "{}", km("FRA", "NRT"));
        assert!((km("LAX", "ORD") - km("ORD", "LAX")).abs() < 1e-6);
        assert!(km("SEA", "ORD") < km("SEA", "NRT") && km("KIX", "NRT") < km("KIX", "ORD"));
    }

    #[test]
    fn a_rays_data_centre() {
        assert_eq!(super::of_ray("a66edd34b8dd14bd-AMS"), Some("AMS"));
        for bad in ["AMS", "x-ams", "x-AMSX", "x-", "x-A1S"] {
            assert_eq!(super::of_ray(bad), None, "{bad}");
        }
    }
}
