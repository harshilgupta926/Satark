'use client';

import { useEffect, useRef } from 'react';

/** Lightweight decorative WebGL atmosphere. It never carries information or blocks input. */
export default function ArcadeAtmosphere() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    let reduced = motionQuery.matches;
    const gl = canvas.getContext('webgl', { alpha: true, antialias: false, powerPreference: 'low-power' });
    if (!gl) return;

    const vertex = `
      attribute vec2 position;
      void main() { gl_Position = vec4(position, 0.0, 1.0); }
    `;
    const fragment = `
      precision mediump float;
      uniform vec2 resolution;
      uniform float time;
      float blob(vec2 p, vec2 c, float r) {
        float d = length(p - c);
        return smoothstep(r, 0.0, d);
      }
      void main() {
        vec2 uv = gl_FragCoord.xy / resolution.xy;
        vec2 p = (uv - 0.5) * vec2(resolution.x / resolution.y, 1.0);
        float t = time * 0.12;
        float a = blob(p, vec2(-0.38 + sin(t) * 0.08, 0.22 + cos(t*.8)*.05), .72);
        float b = blob(p, vec2(.42 + cos(t*.7)*.07, -.12 + sin(t)*.08), .62);
        float c = blob(p, vec2(.02, -.52 + cos(t*.6)*.04), .48);
        vec3 purple = vec3(.40, .18, .82);
        vec3 pink = vec3(.88, .20, .55);
        vec3 blue = vec3(.18, .38, .82);
        vec3 color = purple * a * .23 + pink * b * .20 + blue * c * .13;
        float vignette = smoothstep(1.2, .12, length(p * vec2(.75, 1.0)));
        gl_FragColor = vec4(color * vignette, (a*.15 + b*.14 + c*.09) * vignette);
      }
    `;
    function compile(type: number, source: string) {
      const shader = gl!.createShader(type);
      if (!shader) return null;
      gl!.shaderSource(shader, source);
      gl!.compileShader(shader);
      if (!gl!.getShaderParameter(shader, gl!.COMPILE_STATUS)) { gl!.deleteShader(shader); return null; }
      return shader;
    }
    const vs = compile(gl.VERTEX_SHADER, vertex);
    const fs = compile(gl.FRAGMENT_SHADER, fragment);
    if (!vs || !fs) return;
    const program = gl.createProgram();
    if (!program) return;
    gl.attachShader(program, vs); gl.attachShader(program, fs); gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return;
    const buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1,1,-1,-1,1,1,1]), gl.STATIC_DRAW);
    gl.useProgram(program);
    const position = gl.getAttribLocation(program, 'position');
    gl.enableVertexAttribArray(position);
    gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
    const resolution = gl.getUniformLocation(program, 'resolution');
    const time = gl.getUniformLocation(program, 'time');
    let frame = 0;
    let started = performance.now();
    let width = 0, height = 0;
    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      width = Math.max(1, Math.floor(window.innerWidth * dpr));
      height = Math.max(1, Math.floor(window.innerHeight * dpr));
      canvas.width = width; canvas.height = height;
      gl!.viewport(0, 0, width, height);
      gl!.uniform2f(resolution, width, height);
      if (reduced) draw(0);
    };
    const draw = (elapsed: number) => {
      gl!.uniform1f(time, elapsed / 1000);
      gl!.drawArrays(gl!.TRIANGLE_STRIP, 0, 4);
    };
    const tick = (now: number) => {
      if (document.hidden) { frame = 0; return; }
      draw(now - started);
      frame = requestAnimationFrame(tick);
    };
    resize();
    if (!reduced) frame = requestAnimationFrame(tick);
    window.addEventListener('resize', resize, { passive: true });
    const onVisibility = () => {
      if (document.hidden && frame) { cancelAnimationFrame(frame); frame = 0; }
      else if (!document.hidden && !reduced && !frame) { started = performance.now(); frame = requestAnimationFrame(tick); }
    };
    document.addEventListener('visibilitychange', onVisibility);
    // Follow the system setting live: calm the background as soon as reduced motion is turned on.
    const onMotionChange = () => {
      reduced = motionQuery.matches;
      if (reduced) { if (frame) cancelAnimationFrame(frame); frame = 0; draw(0); }
      else if (!frame && !document.hidden) { started = performance.now(); frame = requestAnimationFrame(tick); }
    };
    motionQuery.addEventListener('change', onMotionChange);
    return () => {
      if (frame) cancelAnimationFrame(frame);
      window.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', onVisibility);
      motionQuery.removeEventListener('change', onMotionChange);
      gl!.deleteBuffer(buffer);
      gl!.deleteProgram(program);
      gl!.deleteShader(vs); gl!.deleteShader(fs);
    };
  }, []);

  return <canvas ref={canvasRef} className="arcade-atmosphere" aria-hidden="true" />;
}
