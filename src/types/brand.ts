export type ImpersonationStatus =
  | 'No Similarity Detected'
  | 'Potential Lookalike'
  | 'Possible Brand Impersonation'
  | 'Unicode Homograph Detected'
  | 'Analysis Unavailable';

export interface DeceptiveCharacterDetail {
  char: string;
  codePoint: string;
  replacesLatin: string;
  script: string;
}

export interface HomoglyphDetails {
  hasPunycode: boolean;
  hasMixedScript: boolean;
  deceptiveChars: DeceptiveCharacterDetail[];
  normalizedRepresentation: string;
  decodedUnicode: string;
}

export interface BrandImpersonationAnalysis {
  status: ImpersonationStatus;
  suspectedBrand?: string;
  officialDomain?: string;
  observedDomain: string;
  registrableDomain: string;
  subdomainPart?: string;
  reasons: string[];
  recommendedAction: string;
  confidence: 'confirmed' | 'suspicious' | 'informational';
  isLegitimateOfficial: boolean;
  homoglyphDetails?: HomoglyphDetails;
}

export interface BrandEntry {
  id: string;
  name: string;
  primaryDomain: string;
  aliases: string[];
  brandKeys: string[];
}
