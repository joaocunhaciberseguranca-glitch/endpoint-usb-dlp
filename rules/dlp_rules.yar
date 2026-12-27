rule PortugueseNIF {
    strings:
        $nif = /\b[1-9][0-9]{8}\b/
    condition:
        $nif
}

rule IBAN_PT {
    strings:
        // Permite IBANs PT com ou sem espacos entre blocos
        $iban = /PT50(\s?[0-9]{4}){5}\s?[0-9]/ nocase
    condition:
        $iban
}

rule SensitiveKeyword {
    strings:
        $kw1 = "Confidencial" nocase
        $kw2 = "Secreto" nocase
    condition:
        any of them
}
