// Write imports and JNI entry points, one per line. Run by the Argus Ghidra phase.
//@category Argus
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;
public class ArgusExport extends GhidraScript {
  public void run() throws Exception {
    try (PrintWriter w = new PrintWriter(new FileWriter(getScriptArgs()[0], true))) {
      FunctionIterator it = currentProgram.getFunctionManager().getExternalFunctions();
      while (it.hasNext()) w.println(currentProgram.getName()+"\timport\t"+it.next().getName());
      it = currentProgram.getFunctionManager().getFunctions(true);
      while (it.hasNext()) { Function f = it.next(); if (f.getName().startsWith("Java_") || f.getName().equals("JNI_OnLoad")) w.println(currentProgram.getName()+"\tjni\t"+f.getName()); }
    }
  }
}
