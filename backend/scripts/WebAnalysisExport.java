// Headless post-script that exports a bounded structured analysis snapshot.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public class WebAnalysisExport extends GhidraScript {
    private static final int MAX_BLOCKS = 256;
    private static final int MAX_FUNCTIONS = 500;
    private static final int MAX_SYMBOLS = 1000;
    private static final int MAX_INSTRUCTIONS = 2000;
    private static final int MAX_DECOMPILES = 20;

    private String q(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 32) out.append(String.format("\\u%04x", (int)c));
                    else out.append(c);
            }
        }
        return out.append('"').toString();
    }

    private String address(Address a) {
        return a == null ? "" : a.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length != 1) {
            printerr("Expected exactly one output JSON path.");
            return;
        }

        StringBuilder json = new StringBuilder(128 * 1024);
        json.append("{\"schemaVersion\":1,\"program\":{")
            .append("\"name\":").append(q(currentProgram.getName())).append(',')
            .append("\"language\":").append(q(currentProgram.getLanguage().getLanguageID().getIdAsString())).append(',')
            .append("\"compiler\":").append(q(currentProgram.getCompiler())).append(',')
            .append("\"imageBase\":").append(q(address(currentProgram.getImageBase())))
            .append("},\"memoryBlocks\":[");

        int count = 0;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (count >= MAX_BLOCKS) break;
            if (count++ > 0) json.append(',');
            json.append("{\"name\":").append(q(block.getName()))
                .append(",\"start\":").append(q(address(block.getStart())))
                .append(",\"end\":").append(q(address(block.getEnd())))
                .append(",\"size\":").append(q(Long.toUnsignedString(block.getSize())))
                .append(",\"read\":").append(block.isRead())
                .append(",\"write\":").append(block.isWrite())
                .append(",\"execute\":").append(block.isExecute())
                .append(",\"initialized\":").append(block.isInitialized()).append('}');
        }

        json.append("],\"functions\":[");
        count = 0;
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        decompiler.setSimplificationStyle("decompile");
        boolean decompilerReady = decompiler.openProgram(currentProgram);
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext() && count < MAX_FUNCTIONS && !monitor.isCancelled()) {
            Function function = functions.next();
            if (count++ > 0) json.append(',');
            json.append("{\"name\":").append(q(function.getName()))
                .append(",\"entry\":").append(q(address(function.getEntryPoint())))
                .append(",\"namespace\":").append(q(function.getParentNamespace().getName()))
                .append(",\"external\":").append(function.isExternal())
                .append(",\"thunk\":").append(function.isThunk())
                .append(",\"signature\":").append(q(function.getSignature().getPrototypeString()))
                .append(",\"decompiled\":");
            String cCode = "";
            if (decompilerReady && !function.isExternal() && count <= MAX_DECOMPILES) {
                DecompileResults result = decompiler.decompileFunction(function, 5, monitor);
                if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    cCode = result.getDecompiledFunction().getC();
                }
            }
            json.append(q(cCode)).append('}');
        }
        decompiler.dispose();

        json.append("],\"symbols\":[");
        count = 0;
        SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
        while (symbols.hasNext() && count < MAX_SYMBOLS) {
            Symbol symbol = symbols.next();
            if (count++ > 0) json.append(',');
            json.append("{\"name\":").append(q(symbol.getName()))
                .append(",\"address\":").append(q(address(symbol.getAddress())))
                .append(",\"type\":").append(q(symbol.getSymbolType().toString())).append('}');
        }

        json.append("],\"instructions\":[");
        count = 0;
        InstructionIterator instructions = currentProgram.getListing().getInstructions(true);
        while (instructions.hasNext() && count < MAX_INSTRUCTIONS && !monitor.isCancelled()) {
            Instruction instruction = instructions.next();
            if (count++ > 0) json.append(',');
            json.append("{\"address\":").append(q(address(instruction.getAddress())))
                .append(",\"text\":").append(q(instruction.toString())).append('}');
        }
        json.append("],\"truncated\":{")
            .append("\"memoryBlocks\":").append(currentProgram.getMemory().getBlocks().length > MAX_BLOCKS).append(',')
            .append("\"functions\":").append(currentProgram.getFunctionManager().getFunctionCount() > MAX_FUNCTIONS).append(',')
            .append("\"symbols\":").append(symbols.hasNext()).append(',')
            .append("\"instructions\":").append(instructions.hasNext())
            .append("}}");

        Files.writeString(Path.of(args[0]), json.toString(), StandardCharsets.UTF_8);
        println("Web analysis JSON exported.");
    }
}