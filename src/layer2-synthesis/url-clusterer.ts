import type { InferredPrimitiveType } from '../types/contracts.js';

export interface ExtractedPathParam {
  name: string;
  value: string | number;
  inferredType: InferredPrimitiveType;
}

export interface NormalizedPathInfo {
  pathTemplate: string;
  params: ExtractedPathParam[];
}

interface SegmentClassification {
  isDynamic: boolean;
  inferredType: InferredPrimitiveType;
  parsedValue: string | number;
}

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const NUMERIC_ID_REGEX = /^\d+$/;
const HEX_OBJECT_ID_REGEX = /^[0-9a-f]{24}$/i;
const PREFIXED_ID_REGEX = /^[a-z]{2,6}[-_][a-z0-9]{3,}$/i;
const OPAQUE_TOKEN_REGEX =
  /^(?=.{24,}$)(?=.*\d)(?=.*[a-zA-Z])[A-Za-z0-9_-]+={0,2}$/;

function classifySegment(segment: string): SegmentClassification {
  if (NUMERIC_ID_REGEX.test(segment)) {
    return {
      isDynamic: true,
      inferredType: 'number',
      parsedValue: Number(segment),
    };
  }

  if (
    UUID_REGEX.test(segment) ||
    HEX_OBJECT_ID_REGEX.test(segment) ||
    PREFIXED_ID_REGEX.test(segment) ||
    OPAQUE_TOKEN_REGEX.test(segment)
  ) {
    return {
      isDynamic: true,
      inferredType: 'string',
      parsedValue: segment,
    };
  }

  return {
    isDynamic: false,
    inferredType: 'string',
    parsedValue: segment,
  };
}

export function normalizeUrlPath(pathname: string): NormalizedPathInfo {
  const cleanPathname = pathname.split('?')[0] ?? '/';
  const segments = cleanPathname.split('/').filter((seg) => seg.length > 0);

  if (segments.length === 0) {
    return {
      pathTemplate: '/',
      params: [],
    };
  }

  const normalizedSegments: string[] = [];
  const params: ExtractedPathParam[] = [];
  let dynamicIndex = 0;

  for (const segment of segments) {
    const classification = classifySegment(segment);
    if (classification.isDynamic) {
      dynamicIndex += 1;
      const paramName = dynamicIndex === 1 ? 'id' : `id${dynamicIndex}`;
      normalizedSegments.push(`{${paramName}}`);
      params.push({
        name: paramName,
        value: classification.parsedValue,
        inferredType: classification.inferredType,
      });
    } else {
      normalizedSegments.push(segment);
    }
  }

  return {
    pathTemplate: `/${normalizedSegments.join('/')}`,
    params,
  };
}