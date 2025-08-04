package com.edi.edi_validator.service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;

import com.edi.edi_validator.model.ValidationError;
import com.edi.edi_validator.model.ValidationResult;

/**
 * Service to validate EDI 834 files.
 */
@Service
public class EdiValidationService {

    private static final char SEGMENT_TERMINATOR = '~';
    private static final char DATA_ELEMENT_SEPARATOR = '*';

    // Map to store REF02 values and their line numbers for uniqueness check
    private Map<String, List<Integer>> ref02Occurrences;

    /**
     * Validates an 834 EDI content string.
     *
     * @param ediContent The raw EDI content as a string.
     * @return A ValidationResult object containing a list of errors if any are
     *         found.
     */
    public ValidationResult validate834(String ediContent) {
        ValidationResult result = new ValidationResult();

        // 1. First, perform a high-level check for segment terminators
        List<String> lines = Arrays.asList(ediContent.split("\n"));
        for (int i = 0; i < lines.size() - 1; i++) {
            if (!lines.get(i).endsWith(String.valueOf(SEGMENT_TERMINATOR))) {
                result.addError(new ValidationError(i + 1, null, null,
                        "Segment terminator '~' is missing at the end of the line."));
                return result;
            }
        }
        if (!lines.isEmpty() && !lines.get(lines.size() - 1).trim().isEmpty()
                && !lines.get(lines.size() - 1).endsWith(String.valueOf(SEGMENT_TERMINATOR))) {
            result.addError(new ValidationError(lines.size(), null, null,
                    "Segment terminator '~' is missing at the end of the last segment."));
            return result;
        }

        // 2. If the terminator check passes, proceed with the original validation
        // logic.
        List<String> segments = Arrays.stream(ediContent.split(String.valueOf(SEGMENT_TERMINATOR)))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toList());

        if (segments.isEmpty()) {
            result.addError(new ValidationError(0, "File", null, "File is empty or missing segment terminators."));
            return result;
        }

        validateEnvelope(segments, result);

        // Initialize the map for REF02 uniqueness check
        ref02Occurrences = new HashMap<>();

        int segmentsInTransaction = 0;
        boolean inTransactionSet = false;
        String st02ControlNumber = null;

        for (int i = 0; i < segments.size(); i++) {
            String segmentLine = segments.get(i);
            int lineNumber = i + 1;
            String[] elements = segmentLine.split("\\" + DATA_ELEMENT_SEPARATOR, -1);
            String segmentId = elements[0].trim();

            if ("ST".equals(segmentId)) {
                if (elements.length < 2 || !"834".equals(elements[1].trim())) {
                    result.addError(new ValidationError(lineNumber, "ST", "ST01",
                            "Invalid transaction set. The file should be an 834."));
                    return result;
                }

                if (elements.length > 2 && !elements[2].isEmpty()) {
                    st02ControlNumber = elements[2].trim();
                } else {
                    result.addError(new ValidationError(lineNumber, "ST", "ST02", "ST02 is a mandatory field."));
                }

                inTransactionSet = true;
                segmentsInTransaction = 1;
            } else if (inTransactionSet) {
                segmentsInTransaction++;
            }

            switch (segmentId) {
                case "ISA":
                    validateISA(lineNumber, elements, result);
                    break;
                case "BGN":
                    validateBGN(lineNumber, elements, result);
                    break;
                case "REF":
                    validateREF(lineNumber, elements, result);
                    break;
                case "DTP":
                    validateDTP(lineNumber, elements, result);
                    break;
                case "INS":
                    validateINS(lineNumber, elements, result);
                    break;
                case "NM1":
                    validateNM1(lineNumber, elements, result);
                    break;
                case "N3":
                    validateN3(lineNumber, elements, result);
                    break;
                case "N4":
                    validateN4(lineNumber, elements, result);
                    break;
                case "DMG":
                    validateDMG(lineNumber, elements, result);
                    break;
                case "N1":
                    validateN1(lineNumber, elements, result);
                    break;
                case "HD":
                    validateHD(lineNumber, elements, result);
                    break;
                case "PER":
                    validatePER(lineNumber, elements, result);
                    break;
                case "SE":
                    validateSE(lineNumber, elements, result, segmentsInTransaction);

                    if (st02ControlNumber != null) {
                        if (elements.length > 2 && !elements[2].isEmpty()) {
                            String se02ControlNumber = elements[2].trim();
                            if (!st02ControlNumber.equals(se02ControlNumber)) {
                                result.addError(new ValidationError(lineNumber, "SE", "SE02",
                                        "ST02 (" + st02ControlNumber + ") and SE02 (" + se02ControlNumber
                                                + ") must be identical."));
                            }
                        } else {
                            result.addError(
                                    new ValidationError(lineNumber, "SE", "SE02", "SE02 is a mandatory field."));
                        }
                    }

                    inTransactionSet = false;
                    segmentsInTransaction = 0;
                    st02ControlNumber = null;
                    break;
                case "GS":
                case "GE":
                case "IEA":
                    break;
                default:
                    break;
            }
        }

        // Post-processing check for REF02 uniqueness
        validateUniqueRef02(ref02Occurrences, result);

        validateControlNumbersAndLoops(segments, result);

        return result;
    }

    private void validateEnvelope(List<String> segments, ValidationResult result) {
        if (!segments.get(0).startsWith("ISA" + DATA_ELEMENT_SEPARATOR)) {
            result.addError(new ValidationError(1, "ISA", null, "Missing ISA segment at the beginning of the file."));
        }
        if (!segments.get(segments.size() - 1).startsWith("IEA" + DATA_ELEMENT_SEPARATOR)) {
            result.addError(
                    new ValidationError(segments.size(), "IEA", null, "Missing IEA segment at the end of the file."));
        }
    }

    private void validateISA(int lineNumber, String[] elements, ValidationResult result) {
        // ISA02 Validation: Must be exactly 10 characters long.
        if (elements.length < 3 || elements[2].length() != 10) {
            result.addError(new ValidationError(lineNumber, "ISA", "ISA02",
                    "ISA02 (Authorization Information) must be exactly 10 characters long. Found length: "
                            + (elements.length > 2 ? elements[2].length() : "missing") + "."));
        }

        // ISA04 Validation: Must be exactly 10 characters long.
        if (elements.length < 5 || elements[4].length() != 10) {
            result.addError(new ValidationError(lineNumber, "ISA", "ISA04",
                    "ISA04 (Security Information) must be exactly 10 characters long. Found length: "
                            + (elements.length > 4 ? elements[4].length() : "missing") + "."));
        }
    }

    private void validateBGN(int lineNumber, String[] elements, ValidationResult result) {
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(
                    new ValidationError(lineNumber, "BGN", "BGN01", "BGN01 is a mandatory field and cannot be empty."));
            return;
        }

        String bgn01Value = elements[1].trim();
        List<String> allowedBgn01Values = Arrays.asList("00", "15", "22");
        if (!allowedBgn01Values.contains(bgn01Value)) {
            result.addError(new ValidationError(lineNumber, "BGN", "BGN01",
                    "BGN01 can only have values '00', '15', or '22'. Found: '" + bgn01Value + "'."));
        }

        if (elements.length < 3 || elements[2].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "BGN", "BGN02",
                    "BGN02 (Transaction Set Purpose Code) is mandatory."));
        }

        if (elements.length < 4 || elements[3].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "BGN", "BGN03",
                    "BGN03 (Date) is a mandatory field and cannot be empty."));
            return;
        }

        String bgn03Value = elements[3].trim();

        if (bgn03Value.length() != 8) {
            result.addError(new ValidationError(lineNumber, "BGN", "BGN03",
                    "BGN03 (Date) must be exactly 8 digits long (CCYYMMDD format). Found length: " + bgn03Value.length()
                            + "."));
        }

        if (!isNumeric(bgn03Value)) {
            result.addError(new ValidationError(lineNumber, "BGN", "BGN03",
                    "BGN03 (Date) must contain only numbers. Found: '" + bgn03Value + "'."));
        }
    }

    private void validateREF(int lineNumber, String[] elements, ValidationResult result) {
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "REF", "REF01", "REF01 is a mandatory field."));
            return;
        }

        // Collect REF02 for later uniqueness validation
        if (elements.length > 2 && !elements[2].isEmpty()) {
            String ref02Value = elements[2].trim();
            ref02Occurrences.computeIfAbsent(ref02Value, k -> new ArrayList<>()).add(lineNumber);
        }

        String ref01Value = elements[1].trim();

        // Validation for REF01 = '38'
        if ("38".equals(ref01Value)) {
            if (elements.length < 3 || elements[2].isEmpty()) {
                result.addError(
                        new ValidationError(lineNumber, "REF", "REF02", "REF02 is required when REF01 is '38'."));
            }
        }
        // Validation for REF01 = '0F' (Subscriber Identifier)
        else if ("0F".equals(ref01Value)) {
            if (elements.length < 3 || elements[2].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "REF", "REF02",
                        "REF02 (Subscriber Identifier) is mandatory when REF01 is '0F'."));
                return;
            }
            String ref02Value = elements[2].trim();
            if (!isNumeric(ref02Value) || ref02Value.length() != 9) {
                result.addError(new ValidationError(lineNumber, "REF", "REF02",
                        "REF02 (Subscriber Identifier) must be exactly 9 digits long and contain only numbers. Found: '"
                                + ref02Value + "'."));
            }
        }
        // Validation for REF01 = '1L' (Policy Number)
        else if ("1L".equals(ref01Value)) {
            if (elements.length < 3 || elements[2].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "REF", "REF02",
                        "REF02 (Policy Number) is mandatory when REF01 is '1L'."));
                return;
            }
            String ref02Value = elements[2].trim();
            if (!isNumeric(ref02Value) || ref02Value.length() != 9) {
                result.addError(new ValidationError(lineNumber, "REF", "REF02",
                        "REF02 (Policy Number) must be exactly 9 digits long and contain only numbers. Found: '"
                                + ref02Value + "'."));
            }
        } else {
            result.addError(new ValidationError(lineNumber, "REF", "REF01",
                    "REF01 can only have values '38', '0F', or '1L'. Found: '" + ref01Value + "'."));
        }
    }

    // New method to validate that all REF02 values are unique
    private void validateUniqueRef02(Map<String, List<Integer>> ref02Occurrences, ValidationResult result) {
        for (Map.Entry<String, List<Integer>> entry : ref02Occurrences.entrySet()) {
            if (entry.getValue().size() > 1) {
                String duplicateRef = entry.getKey();
                String lineNumbers = entry.getValue().stream()
                        .map(String::valueOf)
                        .collect(Collectors.joining(", "));
                result.addError(new ValidationError(0, "REF", "REF02",
                        "Duplicate REF02 value '" + duplicateRef + "' found on lines: " + lineNumbers
                                + ". All REF02 values must be unique."));
            }
        }
    }

    private void validateDTP(int lineNumber, String[] elements, ValidationResult result) {
        // Validate DTP01
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "DTP", "DTP01", "DTP01 is a mandatory field."));
            return;
        }

        String dtp01Value = elements[1].trim();
        List<String> allowedDtp01Values = Arrays.asList("300", "303", "343", "348", "349", "543", "695");
        if (!allowedDtp01Values.contains(dtp01Value)) {
            result.addError(new ValidationError(lineNumber, "DTP", "DTP01",
                    "DTP01 can only have values '300', '303', '343', '348', '349', '543', or '695'. Found: '"
                            + dtp01Value + "'."));
        }

        // Validate DTP02
        if (elements.length < 3 || elements[2].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "DTP", "DTP02",
                    "DTP02 (Date Time Period Format Qualifier) is a mandatory field."));
            return;
        }

        String dtp02Value = elements[2].trim();
        List<String> allowedDtp02Values = Arrays.asList("D8", "RD8");
        if (!allowedDtp02Values.contains(dtp02Value)) {
            result.addError(new ValidationError(lineNumber, "DTP", "DTP02",
                    "DTP02 must be 'D8' or 'RD8'. Found: '" + dtp02Value + "'."));
        }

        // Validate DTP03, dependent on DTP02 being 'D8' or 'RD8'
        if (allowedDtp02Values.contains(dtp02Value)) {
            if (elements.length < 4 || elements[3].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "DTP", "DTP03",
                        "DTP03 (Date Value) is mandatory when DTP02 is 'D8' or 'RD8'."));
                return;
            }

            String dateValue = elements[3].trim();
            if (dateValue.length() != 8) {
                result.addError(new ValidationError(lineNumber, "DTP", "DTP03",
                        "DTP03 must be exactly 8 digits long (CCYYMMDD format). Found length: " + dateValue.length()
                                + "."));
            }
            if (!isNumeric(dateValue)) {
                result.addError(new ValidationError(lineNumber, "DTP", "DTP03",
                        "DTP03 must contain only numbers. Found: '" + dateValue + "'."));
            }
        }
    }

    private void validateINS(int lineNumber, String[] elements, ValidationResult result) {
        // INS01 Validation
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "INS", "INS01", "INS01 is a mandatory field."));
        } else if (!("Y".equals(elements[1]) || "N".equals(elements[1]))) {
            result.addError(new ValidationError(lineNumber, "INS", "INS01", "INS01 value must be 'Y' or 'N'."));
        }

        // INS02 Validation
        if (elements.length > 2 && !elements[2].isEmpty()) {
            String ins02Value = elements[2].trim();
            boolean isValidValue = false;

            // Check for numeric ranges and specific codes
            if (isNumeric(ins02Value)) {
                int numericValue = Integer.parseInt(ins02Value);
                if ((numericValue == 1) || (numericValue >= 3 && numericValue <= 19)
                        || (numericValue >= 23 && numericValue <= 26)
                        || (numericValue == 31) || (numericValue == 38) || (numericValue == 53)
                        || (numericValue == 60)) {
                    isValidValue = true;
                }
            } else {
                List<String> allowedAlphaValues = Arrays.asList("D2", "G8", "G9");
                if (allowedAlphaValues.contains(ins02Value)) {
                    isValidValue = true;
                }
            }

            if (!isValidValue) {
                result.addError(new ValidationError(lineNumber, "INS", "INS02",
                        "INS02 can only be '01', '03' to '19', '23' to '26', '31', '38', '53', '60', 'D2', 'G8', or 'G9'. Found: '"
                                + ins02Value + "'."));
            }
        }

        // INS03 Validation
        if (elements.length > 3 && !elements[3].isEmpty()) {
            String ins03Value = elements[3].trim();
            List<String> allowedIns03Values = Arrays.asList("001", "021", "024", "025", "030");
            if (!allowedIns03Values.contains(ins03Value)) {
                result.addError(new ValidationError(lineNumber, "INS", "INS03",
                        "INS03 can only be '001', '021', '024', '025', or '030'. Found: '" + ins03Value + "'."));
            }
        }
    }

    private void validateNM1(int lineNumber, String[] elements, ValidationResult result) {
        // NM101 Validation
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "NM1", "NM101", "NM101 is a mandatory field."));
        } else {
            String nm101Value = elements[1].trim();
            List<String> allowedNm101Values = Arrays.asList("74", "IL");
            if (!allowedNm101Values.contains(nm101Value)) {
                result.addError(new ValidationError(lineNumber, "NM1", "NM101",
                        "NM101 can only have values '74' or 'IL'. Found: '" + nm101Value + "'."));
            }
        }

        // NM102 Validation
        if (elements.length < 3 || elements[2].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "NM1", "NM102", "NM102 is a mandatory field."));
        } else {
            String nm102Value = elements[2].trim();
            if (!"1".equals(nm102Value)) {
                result.addError(new ValidationError(lineNumber, "NM1", "NM102",
                        "NM102 must be '1'. Found: '" + nm102Value + "'."));
            }
        }
    }

    private void validateN3(int lineNumber, String[] elements, ValidationResult result) {
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "N3", "N301",
                    "N301 (Address) is a mandatory field and cannot be empty."));
        }
    }

    private void validateN4(int lineNumber, String[] elements, ValidationResult result) {
        // N401 (City Name) Validation
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "N4", "N401",
                    "N401 (City Name) is a mandatory field and cannot be empty."));
        }

        // N403 (Zip Code) Validation
        if (elements.length < 4 || elements[3].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "N4", "N403",
                    "N403 (Zip Code) is a mandatory field and cannot be empty."));
            return;
        }

        String zipCode = elements[3].trim();
        if (!isNumeric(zipCode)) {
            result.addError(new ValidationError(lineNumber, "N4", "N403", "Zip code must contain only digits."));
        } else if (zipCode.length() != 5) {
            result.addError(new ValidationError(lineNumber, "N4", "N403",
                    "Zip code must be exactly 5 digits long. Found length: " + zipCode.length() + "."));
        }
    }

    private void validateDMG(int lineNumber, String[] elements, ValidationResult result) {
        // DMG01 Validation (Date Time Period Format Qualifier)
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "DMG", "DMG01", "DMG01 is a mandatory field."));
        } else if (!"D8".equals(elements[1].trim())) {
            result.addError(new ValidationError(lineNumber, "DMG", "DMG01",
                    "DMG01 must be 'D8' (CCYYMMDD). Found: '" + elements[1].trim() + "'."));
        }

        // DMG02 Validation (Date of Birth)
        if (elements.length < 3 || elements[2].isEmpty()) {
            result.addError(
                    new ValidationError(lineNumber, "DMG", "DMG02", "DMG02 (Date of Birth) is a mandatory field."));
        } else {
            String dob = elements[2].trim();
            if (dob.length() != 8) {
                result.addError(new ValidationError(lineNumber, "DMG", "DMG02",
                        "DMG02 (Date of Birth) must be exactly 8 digits long (CCYYMMDD format). Found length: "
                                + dob.length() + "."));
            }
            if (!isNumeric(dob)) {
                result.addError(new ValidationError(lineNumber, "DMG", "DMG02",
                        "DMG02 (Date of Birth) must contain only numbers."));
            }
        }

        // DMG03 Validation (Gender Code)
        if (elements.length < 4 || elements[3].isEmpty()) {
            result.addError(
                    new ValidationError(lineNumber, "DMG", "DMG03", "DMG03 (Gender Code) is a mandatory field."));
        } else {
            String genderCode = elements[3].trim();
            if (!Arrays.asList("F", "M", "U").contains(genderCode)) {
                result.addError(new ValidationError(lineNumber, "DMG", "DMG03",
                        "DMG03 (Gender Code) must be 'F', 'M', or 'U'. Found: '" + genderCode + "'."));
            }
        }
    }

    private void validateN1(int lineNumber, String[] elements, ValidationResult result) {
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "N1", "N101",
                    "N101 (Entity Identifier Code) is a mandatory field."));
            return;
        }

        String n101Value = elements[1].trim();

        // Logic for N101 = 'P5' (Plan Sponsor)
        if ("P5".equals(n101Value)) {
            // N102 is mandatory for Plan Sponsor
            if (elements.length < 3 || elements[2].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "N1", "N102",
                        "N102 (Name) is a mandatory field when N101 is 'P5' (Plan Sponsor)."));
            }

            // N103 is now mandatory for Plan Sponsor
            if (elements.length < 4 || elements[3].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "N1", "N103",
                        "N103 (Identification Code Qualifier) is missing for the Plan Sponsor."));
                return;
            }

            // N103 value validation
            String n103Value = elements[3].trim();
            List<String> allowedN103Values = Arrays.asList("24", "94", "FI");
            if (!allowedN103Values.contains(n103Value)) {
                result.addError(new ValidationError(lineNumber, "N1", "N103",
                        "N103 (Identification Code Qualifier) for the Plan Sponsor can only be '24', '94', or 'FI'. Found: '"
                                + n103Value + "'."));
            }
        }
        // Logic for N101 = 'IN' (Insurer or Payer)
        else if ("IN".equals(n101Value)) {
            // N102 is mandatory for Insurer
            if (elements.length < 3 || elements[2].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "N1", "N102",
                        "N102 (Insurer Name) is a mandatory field when N101 is 'IN'."));
            }

            // N103 validation for Insurer
            if (elements.length < 4 || elements[3].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "N1", "N103",
                        "N103 (Identification Code Qualifier) is missing for the Insurer."));
                return;
            }

            String n103Value = elements[3].trim();
            List<String> allowedN103Values = Arrays.asList("94", "FI", "XV");
            if (!allowedN103Values.contains(n103Value)) {
                result.addError(new ValidationError(lineNumber, "N1", "N103",
                        "N103 (Identification Code Qualifier) for the Insurer can only be '94', 'FI', or 'XV'. Found: '"
                                + n103Value + "'."));
            }
        }
        // Logic for N101 = 'BO' or 'TV'
        else if ("BO".equals(n101Value) || "TV".equals(n101Value)) {
            // N102 is mandatory
            if (elements.length < 3 || elements[2].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "N1", "N102",
                        "N102 (Name) is a mandatory field when N101 is 'BO' or 'TV'."));
            }

            // N103 validation
            if (elements.length < 4 || elements[3].isEmpty()) {
                result.addError(new ValidationError(lineNumber, "N1", "N103",
                        "N103 (Identification Code Qualifier) is missing for 'BO' or 'TV'."));
                return;
            }

            String n103Value = elements[3].trim();
            List<String> allowedN103Values = Arrays.asList("94", "FI", "XV");
            if (!allowedN103Values.contains(n103Value)) {
                result.addError(new ValidationError(lineNumber, "N1", "N103",
                        "N103 (Identification Code Qualifier) for 'BO' or 'TV' can only be '94', 'FI', or 'XV'. Found: '"
                                + n103Value + "'."));
            }
        }
    }

    private void validateHD(int lineNumber, String[] elements, ValidationResult result) {
        // HD01 Validation (Maintenance Type Code)
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "HD", "HD01", "HD01 is a mandatory field."));
        } else {
            String hd01Value = elements[1].trim();
            List<String> allowedHd01Values = Arrays.asList("001", "002", "021", "024", "025", "026", "030", "032");
            if (!allowedHd01Values.contains(hd01Value)) {
                result.addError(
                        new ValidationError(lineNumber, "HD", "HD01", "HD01 can only be one of the allowed values: "
                                + String.join(", ", allowedHd01Values) + ". Found: '" + hd01Value + "'."));
            }
        }

        // HD03 Validation (Plan Coverage Description)
        if (elements.length < 4 || elements[3].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "HD", "HD03",
                    "HD03 is a mandatory field when HD segment is present."));
        } else {
            String hd03Value = elements[3].trim();
            List<String> allowedHd03Values = Arrays.asList("AG", "AH", "AJ", "AK", "DCP", "DEN", "EPO", "FAC", "HE",
                    "HLT", "HMO", "LTC", "LTD", "MM", "MOD", "PDG", "POS", "PPO", "PRA", "STD", "UR", "VIS");
            if (!allowedHd03Values.contains(hd03Value)) {
                result.addError(
                        new ValidationError(lineNumber, "HD", "HD03", "HD03 can only be one of the allowed values: "
                                + String.join(", ", allowedHd03Values) + ". Found: '" + hd03Value + "'."));
            }
        }
    }

    private void validatePER(int lineNumber, String[] elements, ValidationResult result) {
        // PER01 Validation
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "PER", "PER01", "PER01 is a mandatory field."));
            return;
        }
        String per01Value = elements[1].trim();
        if (!"IP".equals(per01Value)) {
            result.addError(new ValidationError(lineNumber, "PER", "PER01",
                    "PER01 must be 'IP'. Found: '" + per01Value + "'."));
        }

        // PER03 and PER04 Validation
        if (elements.length >= 4 && !elements[3].isEmpty()) {
            String per03Value = elements[3].trim();
            List<String> allowedPer03Values = Arrays.asList("AP", "BN", "CP", "EM", "EX", "FX", "HP", "TE", "WP");
            if (!allowedPer03Values.contains(per03Value)) {
                result.addError(new ValidationError(lineNumber, "PER", "PER03",
                        "PER03 can only have values from the allowed list. Found: '" + per03Value + "'."));
            }

            if (elements.length < 5 || elements[4].isEmpty()) {
                result.addError(
                        new ValidationError(lineNumber, "PER", "PER04", "PER04 is mandatory when PER03 is present."));
            } else {
                String per04Value = elements[4].trim();
                if (per04Value.length() != 10) {
                    result.addError(new ValidationError(lineNumber, "PER", "PER04",
                            "PER04 must be exactly 10 digits long. Found length: " + per04Value.length() + "."));
                }
                if (!isNumeric(per04Value)) {
                    result.addError(new ValidationError(lineNumber, "PER", "PER04",
                            "PER04 must contain only numbers. Found: '" + per04Value + "'."));
                }
            }
        } else if (elements.length >= 3 && !elements[2].isEmpty()) {
            // Handle case where PER02 is present, but PER03/PER04 are missing
            if (elements.length < 4 || elements[3].isEmpty()) {
                // PER02 is present, so PER03 and PER04 are expected to be present as a pair.
                result.addError(
                        new ValidationError(lineNumber, "PER", "PER03", "PER03 is mandatory when PER02 is present."));
            }
        }
    }

    private void validateSE(int lineNumber, String[] elements, ValidationResult result, int actualSegmentCount) {
        if (elements.length < 2 || elements[1].isEmpty()) {
            result.addError(new ValidationError(lineNumber, "SE", "SE01", "SE01 is a mandatory field."));
            return;
        }
        try {
            int reportedSegmentCount = Integer.parseInt(elements[1]);
            if (reportedSegmentCount != actualSegmentCount) {
                result.addError(new ValidationError(lineNumber, "SE", "SE01",
                        "SE01 count (" + reportedSegmentCount + ") does not match actual segment count ("
                                + actualSegmentCount + ") for this transaction set."));
            }
        } catch (NumberFormatException e) {
            result.addError(new ValidationError(lineNumber, "SE", "SE01", "SE01 must be a valid number."));
        }
    }

    private void validateControlNumbersAndLoops(List<String> segments, ValidationResult result) {
    }

    private boolean isNumeric(String str) {
        if (str == null || str.isEmpty()) {
            return false;
        }
        for (char c : str.toCharArray()) {
            if (!Character.isDigit(c)) {
                return false;
            }
        }
        return true;
    }
}