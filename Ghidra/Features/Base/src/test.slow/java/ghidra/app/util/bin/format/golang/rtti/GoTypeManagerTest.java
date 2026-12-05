/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.bin.format.golang.rtti;

import static org.junit.Assert.*;

import org.junit.Test;

import ghidra.app.util.bin.format.golang.GoVer;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Program;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitor;

public class GoTypeManagerTest extends AbstractGhidraHeadlessIntegrationTest {

	/**
	 * Tests that the empty interface type can be created from the api snapshot when the
	 * binary's RTTI info didn't define it (previously caused a StackOverflowError).
	 *
	 * @throws Exception if error
	 */
	@Test
	public void testEmptyIfaceFromApiSnapshot() throws Exception {
		GoVer ver = GoVer.parse("1.26");
		ProgramBuilder builder = new ProgramBuilder("go", ProgramBuilder._X64, "golang", this);
		try {
			Program program = builder.getProgram();
			GoApiSnapshot gas = GoApiSnapshot.get(ver, "amd64", "linux", TaskMonitor.DUMMY);
			try (GoRttiMapper goBinary =
				new GoRttiMapper(program, null, 8 /*sizeof(64bit_ptr)*/, ver, gas, null)) {
				GoTypeManager goTypes = goBinary.getGoTypes();

				DataType emptyIface = goTypes.findDataType("interface {}");
				assertNotNull(emptyIface);
				assertEquals(16, emptyIface.getLength());

				DataType any = goTypes.findDataType("any");
				assertNotNull(any);
				assertEquals(16, any.getLength());

				// a non-empty interface type defined by the api snapshot
				DataType error = goTypes.findDataType("error");
				assertNotNull(error);
				assertEquals(16, error.getLength());
			}
		}
		finally {
			builder.dispose();
		}
	}
}
